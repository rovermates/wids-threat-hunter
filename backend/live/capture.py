"""Local interfaces only. Reuse exactly the offline TShark field contract."""
import csv
import os
import queue
import re
import subprocess
import time
import pandas as pd
from backend.core.pcap_parser import FIELDS, PcapError, _command, _frame, _version, resolve_tshark
from backend.core.native_stream import NativeLineStream, NativeProcessError


def run_probe(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, encoding='utf8', errors='replace',
                              timeout=12, stdin=subprocess.DEVNULL, shell=False,
                              creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PcapError('Capture capability check failed or timed out. Check TShark and capture-driver installation.') from exc


def local_name(name):
    if os.name == 'nt':
        return bool(re.fullmatch(r'\\Device\\NPF_\{[0-9A-Fa-f-]{36}\}', name))
    return bool(re.fullmatch(r'[A-Za-z0-9_.:-]{1,32}', name)) and name not in {
        'any','lo','randpkt','sshdump','ciscodump','wifidump','udpdump','etwdump'}


def interfaces():
    exe=resolve_tshark(); _version(exe)
    result=run_probe([exe,'-D']); items=[]
    for line in result.stdout.splitlines():
        match=re.fullmatch(r'\d+\. (\S+)(?: \((.*)\))?', line.strip())
        if match and local_name(match[1]):
            items.append({'id':match[1], 'name':match[2] or match[1]})
    return {'items':items,'warning':result.stderr.strip()[-2000:] or (None if items else
        'No local capture interfaces found. Windows needs Npcap; raw Wi-Fi requires a monitor-mode adapter/driver.'),
        'coverage':'Current adapter channel only. Capability is checked before capture starts.'}


def live_command(interface, duration):
    # Require exact discovered device names; never pass user-provided switches or extcap sources.
    if interface not in {i['id'] for i in interfaces()['items']}:
        raise PcapError('Select an available local capture interface.')
    exe=resolve_tshark()
    result=run_probe([exe,'-i',interface,'-I','-L'])
    if result.returncode or not re.search(r'^\s*IEEE802_11_RADIO\s',result.stdout,re.M):
        raise PcapError('This interface cannot provide monitor-mode radiotap Wi-Fi frames. Use a supported adapter/driver; Ethernet capture cannot score AP advertisements.')
    command=_command(exe,'unused')
    index=command.index('-r');command[index:index+2]=['-i',interface,'-I','-y','IEEE802_11_RADIO',
        '-a',f'duration:{duration}','-c','1000000']
    return command


def batches(command, stop, *, interval=2., size=256, deadline_seconds=3600, diagnostics=None):
    """Flush low-volume traffic on time, bound queues, and stop even on a silent interface."""
    quality=diagnostics if diagnostics is not None else {}
    quality.update(rejected_frames=0,last_rejection=None)
    records=[]; last=time.monotonic(); deadline=last+deadline_seconds; previous_time=None; previous_packet=0
    def normalize():
        nonlocal previous_time,previous_packet,records
        try:frame=_frame(records,'live')
        except PcapError:
            valid=[]
            for record in records:
                try:valid.append(_frame([record],'live'))
                except PcapError as exc:
                    quality['rejected_frames']+=1;quality['last_rejection']=str(exc)
            frame=pd.concat(valid) if valid else pd.DataFrame()
        records=[]
        if frame.empty:return frame
        times=frame.timestamp_ns; packets=frame.packet_number
        if times.diff().lt(0).any() or (previous_time is not None and int(times.iloc[0])<previous_time):
            raise PcapError('Capture timestamps moved backwards. Restart monitoring to reset feature history.')
        if packets.diff().le(0).any() or int(packets.iloc[0])<=previous_packet:
            raise PcapError('Capture packet numbers are not increasing.')
        previous_time=int(times.iloc[-1]);previous_packet=int(packets.iloc[-1])
        return frame
    with NativeLineStream(command,queue_size=512) as native:
        while not stop.is_set() and time.monotonic()<deadline:
            try: item=native.queue.get(timeout=.2)
            except queue.Empty: item=''
            if item is None:
                code=native.process.wait(timeout=5)
                native.threads[1].join(timeout=1)
                if code: raise PcapError(f'Live decoder failed ({code}): {native.stderr_tail[-2000:]}')
                break
            if isinstance(item,Exception):raise NativeProcessError(str(item))
            if item:
                row=next(csv.reader([item],delimiter='\t',strict=True))
                if len(row)!=len(FIELDS):raise PcapError('Unexpected live decoder field count.')
                records.append(row)
            if records and (len(records)>=size or time.monotonic()-last>=interval):
                yield normalize();last=time.monotonic()
        if records and not stop.is_set():yield normalize()
