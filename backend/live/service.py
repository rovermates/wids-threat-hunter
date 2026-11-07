"""One bounded monitor per local server; never overwrites uploaded results."""
from pathlib import Path
import threading
import time
from uuid import uuid4
from backend.core.ml_engine import InferenceSession
from backend.core.pcap_parser import _command, resolve_tshark
from backend.live.capture import batches,live_command
from backend.live.detector import LiveDetector
from backend.live.store import LiveStore


class LiveService:
    def __init__(self,settings):
        self.settings=settings;self.store=LiveStore(settings.state_dir/'live.sqlite3')
        self.lock=threading.RLock();self.stop_event=threading.Event();self.worker=None
        self.detector=LiveDetector();self.state={'status':'idle','mode':None,'error':None}
        self.quality={'rejected_frames':0,'last_rejection':None}

    def status(self):
        with self.lock:return {**self.state,**self.detector.snapshot(),'capture_quality':dict(self.quality),
            'containment':{'available':False,'reason':'No managed AP/controller integration is configured. Detection does not disconnect an AP.'},
            'coverage':'Current adapter channel only; no channel hopping.',
            'score_note':'Model score is not a calibrated probability. Confirmation requires 3 of 5 suspicious advertisements spanning at least 2 seconds within 10 seconds.'}

    def start(self,mode,interface,duration):
        with self.lock:
            if self.worker and self.worker.is_alive():raise ValueError('A monitoring session is already active.')
            # Reserve before any slow native check, so concurrent starts cannot overlap.
            self.stop_event=threading.Event();self.detector=LiveDetector()
            self.quality={'rejected_frames':0,'last_rejection':None}
            self.state={'id':uuid4().hex,'status':'starting','mode':mode,'interface':interface,
                        'started_at':time.time(),'duration_seconds':duration,'error':None,'last_batch_ms':None}
            self.store.record('monitor_start_requested',dict(self.state))
            self.worker=threading.Thread(target=self._run,args=(mode,interface,duration),daemon=True,name='wids-live')
            self.worker.start()
            return self.status()

    def _run(self,mode,interface,duration):
        stream=None
        try:
            session=InferenceSession(self.settings.model_path)
            if mode=='replay':
                path=Path(__file__).resolve().parents[2]/'data/sample_wifi.pcap'
                command=_command(resolve_tshark(),path)
            else:command=live_command(interface,duration)
            if self.stop_event.is_set():return
            with self.lock:self.state['status']='running'
            stream=batches(command,self.stop_event,deadline_seconds=duration,size=64 if mode=='replay' else 256,diagnostics=self.quality)
            for raw in stream:
                if self.stop_event.is_set():break
                if raw.empty:continue
                start=time.perf_counter();prediction=session.predict_chunk(raw)
                with self.lock:
                    events=self.detector.consume(raw,prediction,self.store.trusted())
                    self.state['last_batch_ms']=round((time.perf_counter()-start)*1000,2)
                    self.state['last_batch_at']=time.time()
                    for event in events:self.store.record('confirmed_suspicion',{'session_id':self.state['id'],'mode':mode,**event})
                    if self.detector.packets>=1_000_000:break
                if mode=='replay' and self.stop_event.wait(1):break
        except Exception as exc:
            with self.lock:
                self.state.update(status='failed',error=str(exc)[:2000])
                self.store.record('monitor_failed',{'id':self.state['id'],'error':str(exc)[:2000]})
        finally:
            if stream is not None:stream.close()
            with self.lock:
                if self.state['status']!='failed':self.state['status']='stopped' if self.stop_event.is_set() else 'completed'
                self.state['ended_at']=time.time()
                self.store.record('monitor_ended',{'id':self.state['id'],'status':self.state['status']})

    def stop(self):
        with self.lock:
            if self.worker and self.worker.is_alive():
                self.stop_event.set();self.state['status']='stopping'
                self.store.record('monitor_stop_requested',{'id':self.state['id']})
            return self.status()

    def close(self):
        self.stop()
        if self.worker:self.worker.join(timeout=35)

    def change_trusted(self,item=None,bssid=None):
        with self.lock:
            if self.worker and self.worker.is_alive():raise ValueError('Stop monitoring before changing the trusted registry, then restart to reset evidence.')
            if item is not None:self.store.put(item)
            else:self.store.delete(bssid)
            return self.store.trusted()
