from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("authentication", "0008_protectedfolder_created_at"),
    ]

    operations = [
        migrations.AlterField(
            model_name="alert",
            name="alert_type",
            field=models.CharField(
                choices=[
                    ("unauthorized_copy", "Unauthorized Copy"),
                    ("on_leave_login", "On-Leave Login"),
                    ("suspended_login", "Suspended Account Login"),
                    ("off_hours_login", "Off-Hours Login"),
                    ("unauthorized_access", "Unauthorized Access Attempt"),
                    ("admin_access_denied", "Unauthorized Administrator Page Access"),
                    ("rapid_copying", "Rapid Copying"),
                    ("folder_monitor", "Protected Folder Monitor Event"),
                ],
                max_length=50,
            ),
        ),
    ]
