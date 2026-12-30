"""Wire-compatible Envoy ext_proc v3 and gRPC Health v1 protobuf descriptors (zero protoc needed)."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory, struct_pb2

_F = descriptor_pb2.FieldDescriptorProto


def _add_field(
    msg: descriptor_pb2.DescriptorProto,
    name: str,
    number: int,
    ftype: int,
    *,
    label: int = _F.LABEL_OPTIONAL,
    type_name: str | None = None,
    oneof_index: int | None = None,
) -> None:
    f = msg.field.add()
    f.name = name
    f.number = number
    f.label = label
    f.type = ftype
    if type_name is not None:
        f.type_name = type_name
    if oneof_index is not None:
        f.oneof_index = oneof_index


def _add_map_entry(
    parent: descriptor_pb2.DescriptorProto,
    entry_name: str,
    val_type: int,
    val_type_name: str | None = None,
) -> str:
    entry = parent.nested_type.add()
    entry.name = entry_name
    entry.options.map_entry = True
    _add_field(entry, "key", 1, _F.TYPE_STRING)
    _add_field(entry, "value", 2, val_type, type_name=val_type_name)
    return entry_name


def _register_file(pool: descriptor_pool.DescriptorPool, fdp: descriptor_pb2.FileDescriptorProto) -> None:
    pool.AddSerializedFile(fdp.SerializeToString())


@lru_cache(maxsize=1)
def get_ext_proc_types() -> dict[str, Any]:
    """Build and cache wire-compatible Envoy ext_proc v3 + Health v1 message classes."""
    pool = descriptor_pool.DescriptorPool()

    # Register google/protobuf/struct.proto from installed runtime
    struct_fdp = descriptor_pb2.FileDescriptorProto()
    struct_pb2.DESCRIPTOR.CopyToProto(struct_fdp)
    _register_file(pool, struct_fdp)

    # 1. envoy/config/core/v3/base.proto subset
    core_fdp = descriptor_pb2.FileDescriptorProto()
    core_fdp.name = "envoy/config/core/v3/base.proto"
    core_fdp.package = "envoy.config.core.v3"
    core_fdp.syntax = "proto3"
    core_fdp.dependency.append("google/protobuf/struct.proto")

    hv = core_fdp.message_type.add()
    hv.name = "HeaderValue"
    _add_field(hv, "key", 1, _F.TYPE_STRING)
    _add_field(hv, "value", 2, _F.TYPE_STRING)
    _add_field(hv, "raw_value", 3, _F.TYPE_BYTES)

    hvo = core_fdp.message_type.add()
    hvo.name = "HeaderValueOption"
    _add_field(hvo, "header", 1, _F.TYPE_MESSAGE, type_name=".envoy.config.core.v3.HeaderValue")
    _add_field(hvo, "append_action", 3, _F.TYPE_INT32)

    hm = core_fdp.message_type.add()
    hm.name = "HeaderMap"
    _add_field(hm, "headers", 1, _F.TYPE_MESSAGE, label=_F.LABEL_REPEATED, type_name=".envoy.config.core.v3.HeaderValue")

    meta = core_fdp.message_type.add()
    meta.name = "Metadata"
    entry_name = _add_map_entry(meta, "FilterMetadataEntry", _F.TYPE_MESSAGE, ".google.protobuf.Struct")
    _add_field(
        meta,
        "filter_metadata",
        1,
        _F.TYPE_MESSAGE,
        label=_F.LABEL_REPEATED,
        type_name=f".envoy.config.core.v3.Metadata.{entry_name}",
    )

    _register_file(pool, core_fdp)

    # 2. envoy/type/v3/http_status.proto subset
    status_fdp = descriptor_pb2.FileDescriptorProto()
    status_fdp.name = "envoy/type/v3/http_status.proto"
    status_fdp.package = "envoy.type.v3"
    status_fdp.syntax = "proto3"
    hs = status_fdp.message_type.add()
    hs.name = "HttpStatus"
    _add_field(hs, "code", 1, _F.TYPE_INT32)
    _register_file(pool, status_fdp)

    # 2b. envoy/extensions/filters/http/ext_proc/v3/processing_mode.proto subset
    pm_fdp = descriptor_pb2.FileDescriptorProto()
    pm_fdp.name = "envoy/extensions/filters/http/ext_proc/v3/processing_mode.proto"
    pm_fdp.package = "envoy.extensions.filters.http.ext_proc.v3"
    pm_fdp.syntax = "proto3"
    pm_msg = pm_fdp.message_type.add()
    pm_msg.name = "ProcessingMode"
    _add_field(pm_msg, "request_header_mode", 1, _F.TYPE_INT32)
    _add_field(pm_msg, "response_header_mode", 2, _F.TYPE_INT32)
    _add_field(pm_msg, "request_body_mode", 3, _F.TYPE_INT32)
    _add_field(pm_msg, "response_body_mode", 4, _F.TYPE_INT32)
    _add_field(pm_msg, "request_trailer_mode", 5, _F.TYPE_INT32)
    _add_field(pm_msg, "response_trailer_mode", 6, _F.TYPE_INT32)
    _register_file(pool, pm_fdp)

    # 3. envoy/service/ext_proc/v3/external_processor.proto subset
    ep_fdp = descriptor_pb2.FileDescriptorProto()
    ep_fdp.name = "envoy/service/ext_proc/v3/external_processor.proto"
    ep_fdp.package = "envoy.service.ext_proc.v3"
    ep_fdp.syntax = "proto3"
    ep_fdp.dependency.extend([
        "envoy/config/core/v3/base.proto",
        "envoy/extensions/filters/http/ext_proc/v3/processing_mode.proto",
        "envoy/type/v3/http_status.proto",
        "google/protobuf/struct.proto",
    ])

    http_headers = ep_fdp.message_type.add()
    http_headers.name = "HttpHeaders"
    _add_field(http_headers, "headers", 1, _F.TYPE_MESSAGE, type_name=".envoy.config.core.v3.HeaderMap")
    hh_attr_entry = _add_map_entry(http_headers, "AttributesEntry", _F.TYPE_MESSAGE, ".google.protobuf.Struct")
    _add_field(
        http_headers,
        "attributes",
        2,
        _F.TYPE_MESSAGE,
        label=_F.LABEL_REPEATED,
        type_name=f".envoy.service.ext_proc.v3.HttpHeaders.{hh_attr_entry}",
    )
    _add_field(http_headers, "end_of_stream", 3, _F.TYPE_BOOL)

    http_body = ep_fdp.message_type.add()
    http_body.name = "HttpBody"
    _add_field(http_body, "body", 1, _F.TYPE_BYTES)
    _add_field(http_body, "end_of_stream", 2, _F.TYPE_BOOL)

    http_trailers = ep_fdp.message_type.add()
    http_trailers.name = "HttpTrailers"
    _add_field(http_trailers, "trailers", 1, _F.TYPE_MESSAGE, type_name=".envoy.config.core.v3.HeaderMap")

    proc_req = ep_fdp.message_type.add()
    proc_req.name = "ProcessingRequest"
    oo_req = proc_req.oneof_decl.add()
    oo_req.name = "request"
    _add_field(proc_req, "request_headers", 2, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HttpHeaders", oneof_index=0)
    _add_field(proc_req, "response_headers", 3, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HttpHeaders", oneof_index=0)
    _add_field(proc_req, "request_body", 4, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HttpBody", oneof_index=0)
    _add_field(proc_req, "response_body", 5, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HttpBody", oneof_index=0)
    _add_field(proc_req, "request_trailers", 6, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HttpTrailers", oneof_index=0)
    _add_field(proc_req, "response_trailers", 7, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HttpTrailers", oneof_index=0)
    _add_field(proc_req, "metadata_context", 8, _F.TYPE_MESSAGE, type_name=".envoy.config.core.v3.Metadata")
    pr_attr_entry = _add_map_entry(proc_req, "AttributesEntry", _F.TYPE_MESSAGE, ".google.protobuf.Struct")
    _add_field(
        proc_req,
        "attributes",
        9,
        _F.TYPE_MESSAGE,
        label=_F.LABEL_REPEATED,
        type_name=f".envoy.service.ext_proc.v3.ProcessingRequest.{pr_attr_entry}",
    )
    _add_field(proc_req, "observability_mode", 10, _F.TYPE_BOOL)

    hdr_mut = ep_fdp.message_type.add()
    hdr_mut.name = "HeaderMutation"
    _add_field(hdr_mut, "set_headers", 1, _F.TYPE_MESSAGE, label=_F.LABEL_REPEATED, type_name=".envoy.config.core.v3.HeaderValueOption")
    _add_field(hdr_mut, "remove_headers", 2, _F.TYPE_STRING, label=_F.LABEL_REPEATED)

    body_mut = ep_fdp.message_type.add()
    body_mut.name = "BodyMutation"
    oo_bm = body_mut.oneof_decl.add()
    oo_bm.name = "mutation"
    _add_field(body_mut, "body", 1, _F.TYPE_BYTES, oneof_index=0)
    _add_field(body_mut, "clear_body", 2, _F.TYPE_BOOL, oneof_index=0)

    common_resp = ep_fdp.message_type.add()
    common_resp.name = "CommonResponse"
    _add_field(common_resp, "status", 1, _F.TYPE_INT32)
    _add_field(common_resp, "header_mutation", 2, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HeaderMutation")
    _add_field(common_resp, "body_mutation", 3, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.BodyMutation")
    _add_field(common_resp, "trailers", 4, _F.TYPE_MESSAGE, type_name=".envoy.config.core.v3.HeaderMap")
    _add_field(common_resp, "clear_route_cache", 5, _F.TYPE_BOOL)

    hdrs_resp = ep_fdp.message_type.add()
    hdrs_resp.name = "HeadersResponse"
    _add_field(hdrs_resp, "response", 1, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.CommonResponse")

    body_resp = ep_fdp.message_type.add()
    body_resp.name = "BodyResponse"
    _add_field(body_resp, "response", 1, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.CommonResponse")

    trl_resp = ep_fdp.message_type.add()
    trl_resp.name = "TrailersResponse"
    _add_field(trl_resp, "header_mutation", 1, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HeaderMutation")

    imm_resp = ep_fdp.message_type.add()
    imm_resp.name = "ImmediateResponse"
    _add_field(imm_resp, "status", 1, _F.TYPE_MESSAGE, type_name=".envoy.type.v3.HttpStatus")
    _add_field(imm_resp, "headers", 2, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HeaderMutation")
    _add_field(imm_resp, "body", 3, _F.TYPE_BYTES)
    _add_field(imm_resp, "details", 5, _F.TYPE_STRING)

    proc_resp = ep_fdp.message_type.add()
    proc_resp.name = "ProcessingResponse"
    oo_resp = proc_resp.oneof_decl.add()
    oo_resp.name = "response"
    _add_field(proc_resp, "request_headers", 1, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HeadersResponse", oneof_index=0)
    _add_field(proc_resp, "response_headers", 2, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.HeadersResponse", oneof_index=0)
    _add_field(proc_resp, "request_body", 3, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.BodyResponse", oneof_index=0)
    _add_field(proc_resp, "response_body", 4, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.BodyResponse", oneof_index=0)
    _add_field(proc_resp, "request_trailers", 5, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.TrailersResponse", oneof_index=0)
    _add_field(proc_resp, "response_trailers", 6, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.TrailersResponse", oneof_index=0)
    _add_field(proc_resp, "immediate_response", 7, _F.TYPE_MESSAGE, type_name=".envoy.service.ext_proc.v3.ImmediateResponse", oneof_index=0)
    _add_field(proc_resp, "dynamic_metadata", 8, _F.TYPE_MESSAGE, type_name=".google.protobuf.Struct")
    _add_field(proc_resp, "mode_override", 9, _F.TYPE_MESSAGE, type_name=".envoy.extensions.filters.http.ext_proc.v3.ProcessingMode")

    _register_file(pool, ep_fdp)

    # 4. grpc/health/v1/health.proto
    health_fdp = descriptor_pb2.FileDescriptorProto()
    health_fdp.name = "grpc/health/v1/health.proto"
    health_fdp.package = "grpc.health.v1"
    health_fdp.syntax = "proto3"

    hc_req = health_fdp.message_type.add()
    hc_req.name = "HealthCheckRequest"
    _add_field(hc_req, "service", 1, _F.TYPE_STRING)

    hc_resp = health_fdp.message_type.add()
    hc_resp.name = "HealthCheckResponse"
    _add_field(hc_resp, "status", 1, _F.TYPE_INT32)
    _register_file(pool, health_fdp)

    names = [
        "envoy.config.core.v3.HeaderValue",
        "envoy.config.core.v3.HeaderValueOption",
        "envoy.config.core.v3.HeaderMap",
        "envoy.config.core.v3.Metadata",
        "envoy.type.v3.HttpStatus",
        "envoy.extensions.filters.http.ext_proc.v3.ProcessingMode",
        "envoy.service.ext_proc.v3.HttpHeaders",
        "envoy.service.ext_proc.v3.HttpBody",
        "envoy.service.ext_proc.v3.HttpTrailers",
        "envoy.service.ext_proc.v3.ProcessingRequest",
        "envoy.service.ext_proc.v3.HeaderMutation",
        "envoy.service.ext_proc.v3.CommonResponse",
        "envoy.service.ext_proc.v3.HeadersResponse",
        "envoy.service.ext_proc.v3.BodyResponse",
        "envoy.service.ext_proc.v3.TrailersResponse",
        "envoy.service.ext_proc.v3.ImmediateResponse",
        "envoy.service.ext_proc.v3.ProcessingResponse",
        "google.protobuf.Struct",
        "grpc.health.v1.HealthCheckRequest",
        "grpc.health.v1.HealthCheckResponse",
    ]
    return {n.rsplit(".", 1)[-1]: message_factory.GetMessageClass(pool.FindMessageTypeByName(n)) for n in names}


def extract_headers_map(header_map: Any) -> dict[str, str]:
    """Decode Envoy HeaderMap supporting both raw_value (bytes) and value (str)."""
    out: dict[str, str] = {}
    if header_map is None:
        return out
    for hv in getattr(header_map, "headers", ()):
        key = (hv.key or "").lower()
        if not key:
            continue
        raw = getattr(hv, "raw_value", b"")
        if raw:
            val = raw.decode("utf-8", errors="replace")
        else:
            val = hv.value or ""
        if key in out:
            out[key] = f"{out[key]}, {val}"
        else:
            out[key] = val
    return out


def make_header_mutation(
    set_headers: dict[str, str] | None = None,
    remove_headers: tuple[str, ...] | list[str] = (),
) -> Any:
    """Build an Envoy HeaderMutation using raw_value bytes & OVERWRITE_IF_EXISTS_OR_ADD (2)."""
    t = get_ext_proc_types()
    mut = t["HeaderMutation"]()
    if set_headers:
        for k, v in set_headers.items():
            opt = mut.set_headers.add()
            opt.header.key = str(k)
            opt.header.raw_value = str(v).encode("utf-8")
            opt.append_action = 2  # OVERWRITE_IF_EXISTS_OR_ADD
    for rk in remove_headers:
        mut.remove_headers.append(str(rk))
    return mut


def struct_to_dict(st: Any) -> dict[str, Any]:
    """Convert a protobuf Struct (from dynamic descriptor pool or runtime) to a plain Python dict."""
    if st is None or not hasattr(st, "fields"):
        return {}
    out: dict[str, Any] = {}
    for k, v in st.fields.items():
        kind = v.WhichOneof("kind")
        if kind == "string_value":
            out[k] = v.string_value
        elif kind == "number_value":
            out[k] = v.number_value
        elif kind == "bool_value":
            out[k] = v.bool_value
        elif kind == "struct_value":
            out[k] = struct_to_dict(v.struct_value)
        elif kind == "list_value":
            out[k] = [
                iv.string_value if iv.WhichOneof("kind") == "string_value"
                else (iv.number_value if iv.WhichOneof("kind") == "number_value"
                      else (iv.bool_value if iv.WhichOneof("kind") == "bool_value" else None))
                for iv in v.list_value.values
            ]
        else:
            out[k] = None
    return out


def extract_struct_attrs(req: Any, sub_msg: Any = None) -> dict[str, dict[str, Any]]:
    """Extract Envoy attributes map from ProcessingRequest or HttpHeaders."""
    merged: dict[str, dict[str, Any]] = {}
    for src in (req, sub_msg):
        attrs = getattr(src, "attributes", None)
        if attrs:
            for ns, st in attrs.items():
                merged[ns] = struct_to_dict(st)
    return merged
