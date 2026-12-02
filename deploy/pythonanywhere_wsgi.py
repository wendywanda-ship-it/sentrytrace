import os
import sys
from pathlib import Path

from dotenv import load_dotenv

project_dir = Path(
    os.environ.get('SENTRYTRACE_PROJECT_DIR', Path.home() / 'SentryTrace')
).expanduser().resolve()
if not (project_dir / 'manage.py').is_file():
    raise RuntimeError(f'SentryTrace project was not found at {project_dir}')

sys.path.insert(0, str(project_dir))
load_dotenv(project_dir / '.env')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'sentrytrace.settings')

from django.core.wsgi import get_wsgi_application

application = get_wsgi_application()
