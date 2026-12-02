# SentryTrace

SentryTrace is a Django research-data access control project. It uses Django templates, SQLite by default, optional PostgreSQL, TOTP MFA, role-based folder/file ACLs, a forensic hash chain, alerts, compliance exports, and an optional watchdog folder monitor.

## Clean setup (PowerShell)

From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:SENTRYTRACE_DEBUG = "true"
$env:SENTRYTRACE_SECRET_KEY = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))")
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py verify_log --initialize-anchor
.\.venv\Scripts\python.exe manage.py seed_demo
.\.venv\Scripts\python.exe manage.py runserver
```

`seed_demo` prints generated passwords and TOTP keys once, marked **DEMO ONLY**. It does not reset or replace existing demo accounts or their credentials. Save the output for the demo; passwords cannot be recovered later. For a real deployment, do not seed demo accounts.

For an existing database, take a copy before migrations. Apply all migrations with `manage.py migrate`, then run `manage.py verify_log`. Do not initialize a checkpoint against a database whose history has not been reviewed.

The administrator Users page includes standard roles (including **Other**) and lets administrators add organization-specific roles. Role choices are shared by registration approval, account updates, and folder/file access policy forms. Access to protected data is still controlled by the role's explicit ACLs.

## Protected-folder demo sequence

1. Back up `db.sqlite3`, run `python manage.py migrate`, then run `python manage.py seed_demo`. Save the one-time generated credentials and TOTP keys from its **DEMO ONLY** output. Existing accounts with these names are preserved and their credentials are not printed.
2. Start Django with `python manage.py runserver`; open `http://127.0.0.1:8000/login/` and sign in as `admin`. Get the current TOTP with `python manage.py totp_code admin`.
3. Visit `http://127.0.0.1:8000/manage/folders/`. The page lists the real `genomics/` and `outputs/` directories, their permission grids, and a form to create another protected directory. Researcher copy permission is disabled for Genomics and enabled for Public Outputs.
4. Sign out. Open `http://127.0.0.1:8000/login/`, sign in as `jmwangi`, then run `python manage.py totp_code jmwangi` for the MFA code. Visit `http://127.0.0.1:8000/folders/`, then choose **Browse** beside Genomics Project to open `http://127.0.0.1:8000/folders/<folder-id>/`.
5. Open `genomics_v3.csv` or `notes.txt`. The researcher may edit these files. Copying a Genomics file is blocked, logged, and raises a high-severity alert. To confirm a permitted copy, select a permitted source file and Public Outputs as its destination.
6. Sign in again as `admin`; visit `http://127.0.0.1:8000/admin/alerts/` to review alerts, including blocked-copy alerts. The admin dashboard at `http://127.0.0.1:8000/admin-dashboard/` also summarizes open alerts.
7. Try `kndiritu` from a separate browser; its on-leave status blocks sign-in. `newstaff` remains pending and unassigned. Finish with `python manage.py verify_log`.

The older `demo-admin` / `demo-researcher` demonstration remains available in **Demo Research** and **Demo Output**. Seeded sample files are created only when absent, so rerunning the command does not overwrite file contents.

The generated demo account passwords and TOTP secrets are specific to the database where `seed_demo` was first run. The command prints new values; on repeat runs it preserves accounts and does not reset passwords.

## Management commands

```powershell
python manage.py seed_demo
python manage.py totp_code demo-admin
python manage.py verify_log
python manage.py monitor_folders
```

`monitor_folders --duration 30` is useful for a short local check. The folder monitor writes security events as the non-login `system-monitor` user. App writes set a shared cache marker so the monitor can ignore its own file changes. The default cache is shared by processes on one host using Django's file cache. For multiple hosts, configure `SENTRYTRACE_REDIS_URL` to a shared Redis cache.

## Configuration

| Variable | Purpose |
|---|---|
| `SENTRYTRACE_SECRET_KEY` | Required when `SENTRYTRACE_DEBUG=false`; generated ephemerally for local development if absent. |
| `SENTRYTRACE_DEBUG` | Defaults to `true`; set `false` in production. |
| `SENTRYTRACE_ALLOWED_HOSTS` | Comma-separated host names; required when debug is off. |
| `SENTRYTRACE_CSRF_TRUSTED_ORIGINS` | Optional comma-separated HTTPS origins, including the scheme, for custom domains. |
| `PROTECTED_DATA_ROOT` | Root directory for protected folders; defaults to `protected_data/`. `SENTRYTRACE_PROTECTED_DATA_ROOT` remains as a supported alias. |
| `SENTRYTRACE_AUDIT_HEAD_FILE` | External audit checkpoint path; defaults to `.sentrytrace-audit-head` beside the project. Keep it outside database backups and protect it separately. |
| `SENTRYTRACE_DATABASE_URL` | Optional locally; required with debug off. Supports MySQL, PostgreSQL, or an absolute SQLite file URL (`sqlite:////absolute/path/db.sqlite3`) for a single-host demo. |
| `SENTRYTRACE_DB_CONN_MAX_AGE` | Persistent MySQL/PostgreSQL connection age in seconds (default 60). |
| `SENTRYTRACE_TEST_DATABASE_NAME` | Optional existing MySQL test database name, for PythonAnywhere where test databases must be created in advance. |
| `SENTRYTRACE_REDIS_URL` | Optional shared Redis cache for rate limits and watcher suppression. |

When debug is off, Django requires a database URL and host allowlist, then enables HTTPS redirect, secure session/CSRF cookies, HSTS, content-type sniffing protection, and a same-origin referrer policy. The PythonAnywhere WSGI template trusts its HTTPS proxy header. SQLite is supported for local development and a single-host demo; use managed MySQL or PostgreSQL for production workloads with concurrent writes or higher availability needs.

MFA currently supports authenticator-app TOTP only. SMTP/email OTP configuration is not used by the application.

## Permissions and audit design

Administrators have full application-level access. For researchers, an explicit folder deny overrides a file allow, and an explicit file deny overrides a folder allow. A file grant can allow an action when no folder ACL exists; unmatched paths are denied. Copying requires copy permission on the source and edit permission on the destination. Paths are relative to `PROTECTED_DATA_ROOT`; absolute paths, parent traversal, backslashes, symlinks escaping the root, and invalid destinations are rejected.

`authentication.AccessLog` is the canonical append-only log. Existing `AccessLog` rows were rehashed and the 7 legacy `AuditLog` rows were copied into it by migration 0005; the original `AuditLog` and `FileEventLog` tables remain intact as read-only historical archives. New security events are written only to `AccessLog`. Each entry hashes the prior hash, actor, folder/file path, event, IP, UTC timestamp, details, and outcome. `.sentrytrace-audit-head` checkpoints the current tail so truncation of the last rows can be detected. Initialize this checkpoint once after verifying a trusted database restore, then protect and back it up separately.

## Tests

```powershell
python manage.py check
python manage.py makemigrations --check
python manage.py test
```

## Deploying on PythonAnywhere

SentryTrace is a Django WSGI application. The repository includes a Python 3.13 version marker and a copyable WSGI entry point at [`deploy/pythonanywhere_wsgi.py`](./deploy/pythonanywhere_wsgi.py). PythonAnywhere's current `innit` system image supports Python 3.13; Django 6.1 requires Python 3.12 or newer. If your account is on the older `haggis` image, switch to a compatible system image before deploying. Managed MySQL/PostgreSQL is recommended for production workloads; the single-file SQLite option below is intended for a free-plan demo. Do not upload the local `db.sqlite3` or its backups.

### 1. Publish the deployment changes

Commit and push the source you intend to deploy to the existing GitHub repository. Then open a PythonAnywhere Bash console and clone that branch:

```bash
git clone https://github.com/wendywanda-ship-it/sentrytrace.git SentryTrace
cd ~/SentryTrace
```

For a private repository, configure an SSH key on PythonAnywhere and use the repository's SSH clone URL. Deploy only a branch containing the reviewed source and deployment changes.

### 2. Create the Python environment

PythonAnywhere documents Python 3.13 as an available system Python; Django 6.1 requires Python 3.12 or newer.

```bash
mkvirtualenv sentrytrace-venv --python=python3.13
cd ~/SentryTrace
workon sentrytrace-venv
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

In the PythonAnywhere **Web** tab, choose **Manual configuration** and Python 3.13. Set the virtualenv to `/home/<username>/.virtualenvs/sentrytrace-venv`, and set the source code and working directory to `/home/<username>/SentryTrace`.

### 3. Create and protect deployment configuration

For a free-plan demo, use a persistent SQLite database outside the checkout. For a paid plan, create a managed MySQL or PostgreSQL database instead. Copy the example and edit it:

```bash
cd ~/SentryTrace
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(64))"
nano .env
chmod 600 .env
```

Set these values in `.env`, replacing every example value. URL-encode special characters in the database password (the command below prompts without echoing it):

```bash
python -c "from getpass import getpass; from urllib.parse import quote; print(quote(getpass(), safe=''))"
```

```dotenv
SENTRYTRACE_DEBUG=false
SENTRYTRACE_SECRET_KEY=<the-generated-secret>
SENTRYTRACE_ALLOWED_HOSTS=yourusername.pythonanywhere.com
SENTRYTRACE_CSRF_TRUSTED_ORIGINS=https://yourusername.pythonanywhere.com
SENTRYTRACE_DATABASE_URL=sqlite:////home/yourusername/.local/share/sentrytrace/db.sqlite3
SENTRYTRACE_DB_CONN_MAX_AGE=60
SENTRYTRACE_AUDIT_HEAD_FILE=/home/yourusername/.sentrytrace-audit-head
PROTECTED_DATA_ROOT=/home/yourusername/SentryTrace/protected_data
```

Keep `.env` out of Git and do not paste secret values into support requests. The WSGI file loads this file for web workers. Before running management commands in a new Bash console, load the same settings:

```bash
cd ~/SentryTrace
set -a; source .env; set +a
```

Create the SQLite parent directory before migrating: `mkdir -p ~/.local/share/sentrytrace`. The WSGI entry point verifies that the project directory exists. Settings fail with explicit configuration errors if the secret key, allowed hosts, or `SENTRYTRACE_DATABASE_URL` is missing. You may set variables in the WSGI environment instead of `.env`, but do not enable debug mode on a public site.

### 4. Prepare the database and static assets

```bash
workon sentrytrace-venv
cd ~/SentryTrace
set -a; source .env; set +a
python manage.py check --deploy
python manage.py migrate --noinput
python manage.py verify_log --initialize-anchor
python manage.py collectstatic --noinput
python manage.py createsuperuser
mkdir -p ~/SentryTrace/protected_data
```

Initialize the audit checkpoint only for a new, empty production database. If you are restoring records, verify the restored chain and its separately preserved checkpoint instead. Do not run `seed_demo` in production. Add protected research files through a controlled process and set their ACLs in the administrator interface.

If running Django tests against PythonAnywhere MySQL, first create a separate database in the MySQL tab (for example `yourusername$test_sentrytrace`) and set `SENTRYTRACE_TEST_DATABASE_NAME=yourusername$test_sentrytrace`. Never point tests at the production database.

### 5. Configure the Web tab

1. Open the WSGI configuration file linked from the Web tab and replace its contents with [`deploy/pythonanywhere_wsgi.py`](./deploy/pythonanywhere_wsgi.py). The template expects the project at `/home/<username>/SentryTrace`.
2. Under **Static files**, add URL `/static/` mapped to `/home/<username>/SentryTrace/staticfiles`.
3. Click **Reload**.
4. Visit `https://yourusername.pythonanywhere.com/`; `/` redirects to the login page. Check `/health/` for a database-backed readiness response (`{"status":"ok"}`).

Run `collectstatic` again whenever static assets change, then reload the web app. The WSGI app does not automatically start the optional watchdog folder monitor; run that separately only if your plan and operational setup support a persistent background task.

### 6. Updating and troubleshooting

After pushing an update to the deployed branch:

```bash
cd ~/SentryTrace
git pull --ff-only
workon sentrytrace-venv
python -m pip install -r requirements.txt
set -a; source .env; set +a
python manage.py migrate --noinput
python manage.py collectstatic --noinput
```

Then click **Reload** in the Web tab. For import, startup, or HTTP 500 errors, inspect the site's **Error log** and **Server log** links in the Web tab. For configuration checks, run `python manage.py check --deploy`; for database and schema checks, run `python manage.py migrate --check` and `python manage.py verify_log`. A 503 from `/health/` means the configured database could not be reached; the response intentionally does not expose connection details.

## Known limits

- Browser editing is for UTF-8 text files up to 2 MB. Other files can be downloaded if authorized; there is no malware scanning, content-type sandboxing, or OS-level ACL setup.
- The watchdog can report file creation under the watched root, removal, and move-out events. External OS-level copying or downloading from a protected file to an unwatched location is not detectable; moving a file to an unwatched place appears only as a removal. Watchdog does not reliably attribute an event to a process or person.
- The external audit checkpoint is on the same host by default. A host administrator able to alter both database and checkpoint can rewrite history; production should copy checkpoints to a separately controlled/WORM or off-host store.
- TOTP secrets are stored in the application database in plaintext. Use encrypted storage and managed key rotation before production deployment.
- Rate-limit and watcher suppression state is shared by FileBasedCache on one host. Multi-host production requires a shared Redis service. Client IP is `REMOTE_ADDR`; configure trusted proxy handling if deployed behind a proxy.
- MySQL and PostgreSQL URL configuration is implemented, but no live database service was available in this workspace for integration testing.
- Email OTP is not supported; MFA uses authenticator-app TOTP. No password reset, MFA recovery codes, or external identity provider is configured.
