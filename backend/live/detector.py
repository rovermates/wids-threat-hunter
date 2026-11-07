"""Causal confirmation; configured trust is evidence, never an ML bypass."""
from collections import deque
import time
import pandas as pd


def scalar(value):return None if pd.isna(value) else value.item() if hasattr(value,'item') else value


class LiveDetector:
    def __init__(self):
        self.aps={};self.history={};self.packets=0;self.ads=0;self.missing_rssi=0;self.flagged=0

    def consume(self,raw,predictions,trusted):
        registry={a['bssid']:a for a in trusted};protected={a['ssid'] for a in trusted}; events=[]
        self.packets+=len(raw)
        for idx,row in raw.iterrows():
            if not bool(predictions.loc[idx,'evaluated']):continue
            self.flagged+=int(predictions.loc[idx,'rogue_ap_prediction'])
            self.ads+=1;mac=scalar(row.bssid)
            if not mac or mac=='ff:ff:ff:ff:ff:ff':continue
            if mac not in self.aps and len(self.aps)>=2000:raise ValueError('Live AP limit reached (2,000). Stop and start a new session.')
            ssid=scalar(row.ssid);channel=scalar(row.advertised_channel);rssi=scalar(row.rssi_dbm)
            privacy=scalar(row.get('wlan.fixed.capabilities.privacy'))
            privacy={'1':'encrypted','0':'open','True':'encrypted','False':'open'}.get(str(privacy),'unknown')
            t=int(row.timestamp_ns)/1e9; evidence=[]
            if rssi is None:self.missing_rssi+=1
            if int(predictions.loc[idx,'rogue_ap_prediction']):evidence.append('ml_suspicion')
            known=registry.get(mac)
            if known:
                if ssid is not None and ssid!=known['ssid']:evidence.append('authorized_bssid_ssid_changed')
                if known.get('channel') and channel is not None and channel!=known['channel']:evidence.append('authorized_channel_changed')
                if known['security']!='any' and privacy!='unknown' and privacy!=known['security']:evidence.append('authorized_security_changed')
            elif ssid and ssid in protected:evidence.append('unknown_bssid_protected_ssid')
            history=self.history.setdefault(mac,deque(maxlen=5))
            while history and t-history[0][0]>10:history.popleft()
            history.append((t,bool(evidence)))
            confirmed=sum(v for _,v in history)>=3 and t-history[0][0]>=2
            previous=self.aps.get(mac,{}).get('confirmed',False)
            item={'bssid':mac,'ssid':ssid,'channel':channel,'rssi':rssi,'security':privacy,
                  'registered':known is not None,'score':scalar(predictions.loc[idx,'detection_score']),
                  'evidence':evidence,'confirmed':confirmed,'last_seen':t,'received_at':time.time(),
                  'advertisements':self.aps.get(mac,{}).get('advertisements',0)+1}
            self.aps[mac]=item
            if confirmed and not previous:events.append(dict(item))
        return events

    def snapshot(self):
        now=time.time()
        return {'packets':self.packets,'advertisements':self.ads,'missing_rssi':self.missing_rssi,'flagged_advertisements':self.flagged,
                'items':sorted([{**a,'stale':now-a['received_at']>30} for a in self.aps.values()],
                               key=lambda a:(not a['confirmed'],-a['last_seen']))}
