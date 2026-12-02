from unittest.mock import patch

from django.db import DatabaseError, connections
from django.test import TestCase
from django.urls import reverse


class DeploymentEndpointTests(TestCase):
    def test_home_redirects_to_login(self):
        response = self.client.get(reverse('home'))

        self.assertRedirects(response, reverse('login'))

    def test_health_check_reports_database_availability(self):
        response = self.client.get(reverse('health'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'status': 'ok'})

    def test_health_check_does_not_expose_database_errors(self):
        with self.assertLogs('sentrytrace.health', level='ERROR'):
            with patch.object(
                connections['default'],
                'cursor',
                side_effect=DatabaseError('private database detail'),
            ):
                response = self.client.get(reverse('health'))

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'status': 'unavailable'})
        self.assertNotIn('private database detail', response.content.decode())
