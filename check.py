#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import signal
from datetime import datetime
from subprocess import Popen, PIPE

import snowflake.connector
from snowflake.connector import DictCursor
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization

try:
    from scvlib import SecureCredentialsVault  # your internal lib
except Exception:
    SecureCredentialsVault = None

# -----------------------------
# IN-BUILT VALUES (hard-coded)
# -----------------------------
ACCTNAME   = "your_account"
TO_EMAIL   = "you@company.com"

SF_USER    = "sfdbp"
SF_ROLE    = "dbaproi"
SF_WH      = "INFRA_CORE_WH_XS"
SF_DB      = "ADMIN"
SF_SCHEMA  = "DBA"

PROID      = "sfdbp"
VAULT_NS   = "EC_Data_Engineering/snowflake/prod"

CA_BUNDLE  = "/etc/ssl/certs/ca-bundle.crt"
HTTPS_PROXY = "webproxy-cloud-forwarder.ms.com:8080"

PROXY_ENV_KEYS = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "REQUESTS_CA_BUNDLE"]


def sig_handler(signum, frame):
    print("Received signal - exiting")
    sys.exit(1)


def scvData(proid, ns, ms_env="genpop", scv_env="prod", verbose=True):
    """Read PEM private key + passphrase from vault and return DER PKCS8 bytes."""
    if SecureCredentialsVault is None:
        raise RuntimeError("SecureCredentialsVault (scvlib) not importable in this environment.")

    # Temporarily remove proxy/CA vars for vault call
    removed = {}
    for k in PROXY_ENV_KEYS:
        if k in os.environ:
            removed[k] = os.environ[k]
            del os.environ[k]

    try:
        scv = SecureCredentialsVault(ms_env=ms_env, scv_env=scv_env, verbose=verbose)

        # Try sfkey/sfpass, else proid-prefixed keys
        try:
            key_pem = scv.tell_key(namespace=ns, key_name="sfkey")
            passphrase = scv.tell_key(namespace=ns, key_name="sfpass")
        except Exception:
            key_pem = scv.tell_key(namespace=ns, key_name="{}_sfkey".format(proid))
            passphrase = scv.tell_key(namespace=ns, key_name="{}_sfpass".format(proid))

        p_key = serialization.load_pem_private_key(
            key_pem.encode("utf-8"),
            password=passphrase.encode("utf-8"),
            backend=default_backend(),
        )

        pkb = p_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return pkb
    finally:
        # Restore proxy/CA vars
        for k, v in removed.items():
            os.environ[k] = v


def sfconnect2(acct, user, private_key_bytes, warehouse, database, schema, role, login_timeout=30):
    """Key-pair auth Snowflake connection returning DictCursor."""
    ctx = snowflake.connector.connect(
        user=user,
        account=acct,
        warehouse=warehouse,
        private_key=private_key_bytes,
        database=database,
        schema=schema,
        role=role,
        login_timeout=login_timeout,
    )
    return ctx.cursor(DictCursor)


def build_html_table(headers, rows):
    def esc(s):
        return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;").replace("'", "&#39;"))

    th = "".join(["<th>{}</th>".format(esc(h)) for h in headers])
    if not rows:
        return "<table><thead><tr>{}</tr></thead><tbody><tr><td colspan='{}'>No rows</td></tr></tbody></table>".format(th, len(headers))

    body_rows = []
    for r in rows:
        tds = "".join(["<td>{}</td>".format(esc(c)) for c in r])
        body_rows.append("<tr>{}</tr>".format(tds))

    return "<table><thead><tr>{}</tr></thead><tbody>{}</tbody></table>".format(th, "".join(body_rows))


def fn_html_mail(table_html, title):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    style = """
    <style type="text/css">
      body { font-family: Arial, sans-serif; }
      table { border: 1px solid #111; border-collapse: collapse; width: 100%; background: #f1f1f1; }
      th { padding: 10px; text-align: left; background-color: #779E32; color: white; }
      td { padding: 8px; text-align: left; background-color: white; vertical-align: top; }
      tr:nth-child(even) td { background-color: #fafafa; }
      .subtitle { color: #444; }
    </style>
    """
    return """
    <html>
      <head>{}</head>
      <body>
        <h2><center>{} [Date - {}]</center></h2>
        <p class="subtitle">Single-account test report.</p>
        {}
      </body>
    </html>
    """.format(style, title, now, table_html)


def send_email(to_email, subject, text_msg, html_msg=None):
    """Send using /usr/sbin/sendmail if present; else SMTP fallback."""
    from email.message import EmailMessage
    import smtplib

    msg = EmailMessage()
    msg["To"] = to_email
    msg["From"] = os.getenv("EMAIL_FROM", "snowflake-report@localhost")
    msg["Subject"] = subject
    msg.set_content(text_msg)

    if html_msg:
        msg.add_alternative(html_msg, subtype="html")

    sendmail_path = "/usr/sbin/sendmail"
    if os.path.exists(sendmail_path):
        p = Popen([sendmail_path, "-t", "-oi"], stdin=PIPE)
        p.communicate(msg.as_bytes())
        return

    # SMTP fallback (set these env vars if needed)
    smtp_server = os.getenv("SMTP_SERVER", "smtp.office365.com")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_user = os.getenv("SMTP_USER", "")
    smtp_password = os.getenv("SMTP_PASSWORD", "")

    if not smtp_user or not smtp_password:
        raise RuntimeError("Sendmail not found and SMTP creds not set (SMTP_USER/SMTP_PASSWORD).")

    with smtplib.SMTP(smtp_server, smtp_port) as s:
        s.starttls()
        s.login(smtp_user, smtp_password)
        s.send_message(msg)


def main():
    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    # Set CA bundle + proxy for external HTTPS after vault read (if needed)
    os.environ["REQUESTS_CA_BUNDLE"] = CA_BUNDLE
    os.environ["HTTPS_PROXY"] = HTTPS_PROXY

    # 1) Read key from vault
    prvkey = scvData(PROID, VAULT_NS)

    # 2) Connect to Snowflake
    cur = sfconnect2(ACCTNAME, SF_USER, prvkey, SF_WH, SF_DB, SF_SCHEMA, SF_ROLE)

    # 3) Run a simple test query
    cur.execute("SELECT CURRENT_TIMESTAMP() AS CURRENT_TIMESTAMP")
    out = cur.fetchall()  # DictCursor => list of dict
    ts = out[0].get("CURRENT_TIMESTAMP") if out else None

    headers = ["CURRENT_TIMESTAMP"]
    rows = [[("" if ts is None else str(ts))]]

    # 4) Build HTML email
    title = "Snowflake Connection Test - Current Timestamp"
    table_html = build_html_table(headers, rows)
    html_msg = fn_html_mail(table_html, title)

    # 5) Send email
    text_msg = "{}\nValue: {}".format(title, "" if ts is None else str(ts))
    send_email(TO_EMAIL, "Snowflake Timestamp Test", text_msg, html_msg)

    print("Email sent to {} with timestamp {}".format(TO_EMAIL, ts))

    try:
        cur.close()
    except Exception:
        pass


if __name__ == "__main__":
    main()
