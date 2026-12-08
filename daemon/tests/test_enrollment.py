import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from ianitores_daemon import enrollment


class EnrollmentTests(unittest.IsolatedAsyncioTestCase):
    async def test_saved_owner_ignores_changed_environment_and_does_not_bootstrap(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            owner = {'webapp_url': 'https://owner:8443', 'webapp_ca': '', 'enrollment_id': 'attempt',
                'daemon_id': 'daemon', 'token': 'unique', 'cert': 'certificate', 'key': 'private',
                'ca': 'authority', 'client_id': 'owner'}
            (state / 'identity.json').write_text(json.dumps(owner))
            with patch.object(enrollment, 'STATE', state), patch.dict(os.environ, {'IANITORES_INIT_TOKEN': 'generic',
                 'IANITORES_WEBAPP_URL': 'https://attacker'}), patch.object(enrollment, 'exchange', new_callable=AsyncMock) as exchange:
                loaded, boot = await enrollment.provision()
                exchange.assert_not_called()
                self.assertEqual(loaded, owner)
                exchange.return_value = {'confirmed': True}
                await enrollment.confirm(loaded, boot)
                self.assertEqual(exchange.call_args.args[1], 'unique')

    async def test_corrupt_pairing_never_reopens_initialization(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / 'identity.json').write_text('corrupt')
            with patch.object(enrollment, 'STATE', state), patch.object(enrollment, 'exchange', new_callable=AsyncMock) as exchange:
                with self.assertRaises(ValueError):
                    await enrollment.provision()
                exchange.assert_not_called()
