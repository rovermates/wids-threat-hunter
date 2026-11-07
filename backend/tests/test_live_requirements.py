import unittest
from unittest.mock import patch
from backend.live.requirements import requirements

class RequirementsTests(unittest.TestCase):
    def test_missing_decoder_does_not_claim_readiness(self):
        with patch('backend.live.requirements.resolve_tshark',side_effect=ValueError('Install TShark')):
            result=requirements(True)
        self.assertFalse(result['software_ready']);self.assertFalse(result['replay_ready'])
        self.assertFalse(result['hardware_verified'])

    def test_windows_library_is_not_proof_of_hardware_support(self):
        with patch('backend.live.requirements.resolve_tshark',return_value='tshark'), patch(
            'backend.live.requirements._version',return_value='4.4.8'), patch(
            'backend.live.requirements.platform.system',return_value='Windows'), patch(
            'backend.live.requirements.Path.is_file',return_value=True):
            result=requirements(True)
        self.assertTrue(result['software_ready']);self.assertFalse(result['hardware_verified'])
        self.assertEqual(result['checks'][-1]['status'],'verify')

    def test_missing_npcap_does_not_block_replay(self):
        with patch('backend.live.requirements.resolve_tshark',return_value='tshark'), patch(
            'backend.live.requirements._version',return_value='4.4.8'), patch(
            'backend.live.requirements.platform.system',return_value='Windows'), patch(
            'backend.live.requirements.Path.is_file',return_value=False):
            result=requirements(True)
        self.assertFalse(result['software_ready']);self.assertTrue(result['replay_ready'])
