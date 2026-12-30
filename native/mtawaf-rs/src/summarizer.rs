//! Non-blocking prompt-injection-safe async campaign summarizer matching `src/mtawaf/summarizer.py`.

use crossbeam_channel::{bounded, Sender};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct CampaignBrief {
    pub ts: f64,
    pub host: String,
    pub cohort_label: String,
    pub trigger_reason: String,
    pub distinct_ips: usize,
    pub total_events: usize,
    pub err_4xx: usize,
    pub err_5xx: usize,
    pub bad_signals: usize,
    pub dominant_path_prefix: String,
    pub dominant_method: String,
    pub predicate: Map<String, Value>,
    pub backtest_benign_matches: usize,
    pub backtest_benign_total: usize,
    pub backtest_narrowed: bool,
    pub recommended_action: String,
}

impl CampaignBrief {
    pub fn render_text(&self) -> String {
        let mut pred_parts: Vec<String> = self
            .predicate
            .iter()
            .filter(|(k, v)| !v.is_null() && k.as_str() != "exclude_internal")
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        pred_parts.sort();
        let pred_s = if pred_parts.is_empty() {
            "*".to_string()
        } else {
            pred_parts.join(", ")
        };
        let narrow_s = if self.backtest_narrowed { " (auto-narrowed)" } else { "" };
        format!(
            "[mtawaf campaign] host={} cohort={} action={}{narrow_s} | {} | ips={} events={} 4xx={} 5xx={} bad={} dom={} {} | backtest={}/{} benign | pred=({pred_s})",
            self.host,
            self.cohort_label,
            self.recommended_action,
            self.trigger_reason,
            self.distinct_ips,
            self.total_events,
            self.err_4xx,
            self.err_5xx,
            self.bad_signals,
            self.dominant_method,
            self.dominant_path_prefix,
            self.backtest_benign_matches,
            self.backtest_benign_total,
        )
    }

    pub fn to_payload(&self) -> Value {
        serde_json::json!({
            "text": self.render_text(),
            "mtawaf_campaign": {
                "ts": self.ts,
                "host": self.host,
                "cohort_label": self.cohort_label,
                "trigger_reason": self.trigger_reason,
                "distinct_ips": self.distinct_ips,
                "total_events": self.total_events,
                "err_4xx": self.err_4xx,
                "err_5xx": self.err_5xx,
                "bad_signals": self.bad_signals,
                "dominant_path_prefix": self.dominant_path_prefix,
                "dominant_method": self.dominant_method,
                "predicate": self.predicate,
                "backtest": {
                    "benign_matches": self.backtest_benign_matches,
                    "benign_total": self.backtest_benign_total,
                    "narrowed": self.backtest_narrowed,
                },
                "recommended_action": self.recommended_action,
            }
        })
    }
}

pub struct AsyncCampaignSummarizer {
    pub enabled: bool,
    pub max_recent: usize,
    recent: Mutex<VecDeque<CampaignBrief>>,
    pub briefs_total: AtomicU64,
    pub webhooks_sent_total: Arc<AtomicU64>,
    pub webhooks_failed_total: Arc<AtomicU64>,
    tx: Option<Sender<Option<CampaignBrief>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct SummarizerConfigSerde {
    enabled: bool,
    webhook_url: String,
    timeout_sec: f64,
    max_queue: usize,
    max_recent: usize,
}

impl Default for SummarizerConfigSerde {
    fn default() -> Self {
        Self {
            enabled: true,
            webhook_url: String::new(),
            timeout_sec: 3.0,
            max_queue: 64,
            max_recent: 64,
        }
    }
}

impl AsyncCampaignSummarizer {
    fn from_typed(c: SummarizerConfigSerde) -> Self {
        let enabled = c.enabled;
        let webhook_url = c.webhook_url.trim().to_string();
        let timeout_sec = c.timeout_sec.max(0.5);
        let max_queue = c.max_queue.max(4);
        let max_recent = c.max_recent.max(4);
        let webhooks_sent_total = Arc::new(AtomicU64::new(0));
        let webhooks_failed_total = Arc::new(AtomicU64::new(0));

        let (tx, worker) = if enabled && !webhook_url.is_empty() {
            let (tx, rx) = bounded::<Option<CampaignBrief>>(max_queue);
            let url = webhook_url;
            let sent = Arc::clone(&webhooks_sent_total);
            let failed = Arc::clone(&webhooks_failed_total);
            let h = thread::Builder::new()
                .name("mtawaf-summarizer".into())
                .spawn(move || {
                    let agent = ureq::AgentBuilder::new()
                        .timeout(Duration::from_secs_f64(timeout_sec))
                        .build();
                    while let Ok(Some(brief)) = rx.recv() {
                        let body = brief.to_payload().to_string();
                        match agent
                            .post(&url)
                            .set("Content-Type", "application/json")
                            .set("User-Agent", "mtawaf-summarizer/0.6")
                            .send_string(&body)
                        {
                            Ok(resp) if (200..300).contains(&resp.status()) => {
                                sent.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {
                                failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                })
                .ok();
            (Some(tx), h)
        } else {
            (None, None)
        };

        Self {
            enabled,
            max_recent,
            recent: Mutex::new(VecDeque::with_capacity(max_recent.min(64))),
            briefs_total: AtomicU64::new(0),
            webhooks_sent_total,
            webhooks_failed_total,
            tx,
            worker: Mutex::new(worker),
        }
    }

    pub fn from_yaml(val: Option<&serde_yaml::Value>) -> Self {
        Self::from_typed(crate::policy::parse_yaml_section(val))
    }

    pub fn from_json(cfg: &Map<String, Value>) -> Self {
        let c: SummarizerConfigSerde = serde_json::from_value(Value::Object(cfg.clone())).unwrap_or_default();
        Self::from_typed(c)
    }

    pub fn submit(&self, brief: CampaignBrief) {
        if !self.enabled {
            return;
        }
        {
            let mut r = self.recent.lock();
            if r.len() >= self.max_recent {
                r.pop_front();
            }
            r.push_back(brief.clone());
        }
        self.briefs_total.fetch_add(1, Ordering::Relaxed);
        if let Some(ref tx) = self.tx {
            if tx.try_send(Some(brief)).is_err() {
                self.webhooks_failed_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl Drop for AsyncCampaignSummarizer {
    fn drop(&mut self) {
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(None);
        }
        if let Some(h) = self.worker.lock().take() {
            let _ = h.join();
        }
    }
}
