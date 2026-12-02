from django.db import migrations, models


def move_email_mfa_users_to_authenticator(apps, schema_editor):
    User = apps.get_model("authentication", "User")
    users = User.objects.using(schema_editor.connection.alias).filter(mfa_method="email")
    users_with_secret = users.exclude(totp_secret__isnull=True).exclude(totp_secret="")
    users_with_secret.update(mfa_method="authenticator")
    users_without_secret = users.filter(totp_secret__isnull=True) | users.filter(totp_secret="")
    users_without_secret.update(mfa_method="authenticator", mfa_enabled=False)


class Migration(migrations.Migration):
    dependencies = [
        ("authentication", "0009_alter_alert_alert_type"),
    ]

    operations = [
        migrations.RunPython(move_email_mfa_users_to_authenticator, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="user",
            name="mfa_method",
            field=models.CharField(
                choices=[("authenticator", "Google Authenticator")],
                default="authenticator",
                max_length=20,
            ),
        ),
    ]
