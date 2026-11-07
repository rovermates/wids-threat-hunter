import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import numpy as np
import pandas as pd
from fastapi.testclient import TestClient
from backend.app import create_app
from backend.config import DashboardSettings
from backend.core.ml_engine import InferenceSession
from backend.core.pcap_parser import _command,iter_pcap_chunks,resolve_tshark
from backend.live.capture import batches,live_command
from backend.live.detector import LiveDetector
from backend.live.service import LiveService
from backend.tests.pcap_fixtures import beacon,write_pcap


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.settings=DashboardSettings(state_dir=self.root/'state')
        self.path=write_pcap(self.root/'frames.pcap',packets=[(1700000000+i,0,beacon(sequence=i)) for i in range(8)])

    def tearDown(self):self.tmp.cleanup()

    def test_stream_matches_offline_features_and_scores_across_batches(self):
        raw=pd.concat(iter_pcap_chunks(self.path,chunk_size=100))
        offline,features=InferenceSession(self.settings.model_path).predict_with_features(raw)
        session=InferenceSession(self.settings.model_path);parts=[];fp=[]
        for frame in batches(_command(resolve_tshark(),self.path),threading.Event(),size=3):
            p,f=session.predict_with_features(frame);parts.append(p);fp.append(f)
        pd.testing.assert_frame_equal(offline,pd.concat(parts))
        pd.testing.assert_frame_equal(features,pd.concat(fp))

    def test_confirmation_registry_and_gap_reset(self):
        raw=pd.concat(iter_pcap_chunks(self.path));raw['ssid']='protected';raw['bssid']='02:00:00:00:00:02'
        predictions=pd.DataFrame({'evaluated':True,'rogue_ap_prediction':0,'detection_score':.1},index=raw.index)
        trusted=[{'ssid':'protected','bssid':'02:00:00:00:00:01','security':'any','channel':None}]
        detector=LiveDetector();events=detector.consume(raw.iloc[:3],predictions.iloc[:3],trusted)
        self.assertEqual(len(events),1);self.assertIn('unknown_bssid_protected_ssid',events[0]['evidence'])
        late=raw.iloc[3:4].copy();late['timestamp_ns']+=100_000_000_000
        detector.consume(late,predictions.iloc[3:4],trusted)
        self.assertFalse(detector.snapshot()['items'][0]['confirmed'])

    def test_registered_ap_does_not_bypass_model(self):
        raw=pd.concat(iter_pcap_chunks(self.path));pred=pd.DataFrame({'evaluated':True,'rogue_ap_prediction':1,'detection_score':.9},index=raw.index)
        trusted=[{'ssid':'test-wifi','bssid':'02:00:00:00:00:01','security':'any','channel':None}]
        detector=LiveDetector();detector.consume(raw,pred,trusted)
        self.assertTrue(detector.snapshot()['items'][0]['confirmed'])

    def test_interface_injection_is_rejected(self):
        with patch('backend.live.capture.interfaces',return_value={'items':[{'id':'wlan0'}]}):
            with self.assertRaises(ValueError):live_command('wlan0; echo bad',15)

    def test_capture_requires_radiotap_and_keeps_context_frames(self):
        from subprocess import CompletedProcess
        with patch('backend.live.capture.interfaces',return_value={'items':[{'id':'wlan0'}]}), patch(
            'backend.live.capture.run_probe',return_value=CompletedProcess([],0,'  IEEE802_11_RADIO (802.11 plus radiotap)','')):
            command=live_command('wlan0',15)
            self.assertNotIn('-r',command);self.assertIn('-I',command)
            self.assertEqual(command[command.index('-Y')+1],'wlan')
        with patch('backend.live.capture.interfaces',return_value={'items':[{'id':'wlan0'}]}), patch(
            'backend.live.capture.run_probe',return_value=CompletedProcess([],0,'  EN10MB (Ethernet)','')):
            with self.assertRaisesRegex(ValueError,'radiotap'):live_command('wlan0',15)

    def test_silent_process_stop_and_nonzero_exit(self):
        import sys
        stop=threading.Event();timer=threading.Timer(.3,stop.set);timer.start();start=time.monotonic()
        list(batches([sys.executable,'-c','import time;time.sleep(60)'],stop))
        self.assertLess(time.monotonic()-start,5);timer.join()
        with self.assertRaisesRegex(ValueError,'failed'):
            list(batches([sys.executable,'-c','raise SystemExit(2)'],threading.Event()))

    def test_api_registry_origin_guard_and_replay(self):
        with TestClient(create_app(self.settings)) as client:
            body={'ssid':'lab','bssid':'02:11:22:33:44:55','security':'encrypted'}
            self.assertEqual(client.put('/api/live/trusted',json=body,headers={'Origin':'https://evil.example'}).status_code,403)
            self.assertEqual(client.get('/api/live/status',headers={'Host':'evil.example'}).status_code,403)
            self.assertEqual(client.put('/api/live/trusted',json={**body,'bssid':'ff:ff:ff:ff:ff:ff'}).status_code,422)
            self.assertEqual(client.put('/api/live/trusted',json=body).status_code,200)
            self.assertEqual(client.post('/api/live/start',json={'mode':'replay','authorized':False}).status_code,422)
            self.assertEqual(client.post('/api/live/start',json={'mode':'replay','authorized':True}).status_code,202)
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                state=client.get('/api/live/status').json()
                if state['status'] in ['completed','failed']:break
                time.sleep(.1)
            self.assertEqual(state['status'],'completed',state)
            self.assertGreater(state['packets'],0);self.assertEqual(state['mode'],'replay')
            self.assertFalse(state['containment']['available'])
            self.assertIsNone(client.get('/api/metrics').json()['capture'])
            self.assertTrue(client.get('/api/live/audit').json())
        with TestClient(create_app(self.settings)) as client:
            self.assertEqual(len(client.get('/api/live/trusted').json()),1)
            self.assertEqual(client.get('/api/live/status').json()['status'],'idle')

    def test_failed_capture_and_duplicate_start(self):
        service=LiveService(self.settings)
        def blocked(*args):service.stop_event.wait(2);raise ValueError('unsupported adapter')
        try:
            with patch('backend.live.service.live_command',side_effect=blocked):
                service.start('live','wlan0',10)
                with self.assertRaises(ValueError):service.start('live','wlan0',10)
                with self.assertRaises(ValueError):service.change_trusted(bssid='02:11:22:33:44:55')
                service.worker.join(timeout=20)
                self.assertEqual(service.status()['status'],'failed')
                self.assertIn('unsupported',service.status()['error'])
        finally:service.close()

if __name__=='__main__':unittest.main()
