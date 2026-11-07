"""Read-only prerequisites. Never switch radio mode during page load."""
import os
import platform
from pathlib import Path
from backend.core.pcap_parser import resolve_tshark, _version


def requirements(model_ready):
    checks=[]
    try:
        version=_version(resolve_tshark())
        checks.append({'name':'TShark 4.4 or newer','status':'detected','detail':f'TShark {version} detected.'})
        tshark=True
    except Exception as exc:
        tshark=False
        checks.append({'name':'TShark 4.4 or newer','status':'missing','detail':str(exc)})
    checks.append({'name':'Trained detection model','status':'detected' if model_ready else 'missing',
                   'detail':'Bundled model loaded.' if model_ready else 'Model is unavailable. Check the dashboard error and installation.'})
    driver=True
    if platform.system()=='Windows':
        driver=(Path(os.environ.get('SystemRoot','C:/Windows'))/'System32/Npcap/wpcap.dll').is_file()
        checks.append({'name':'Npcap with raw 802.11 support','status':'detected' if driver else 'missing',
                       'detail':'Npcap library found. Raw 802.11 installation option and driver operation still need adapter verification.' if driver else
                       'Install Npcap and select “Support raw 802.11 traffic (and monitor mode) for wireless adapters”.'})
    else:
        checks.append({'name':'Capture permissions and wireless driver','status':'verify',
                       'detail':'Use a monitor-capable wireless interface with permission to capture. Linux is recommended.'})
    checks.append({'name':'Monitor-mode Wi-Fi adapter / driver','status':'verify',
                   'detail':'Raw 802.11 plus radiotap is required. A normal Wi-Fi connection or Ethernet adapter is not enough. Use Check interfaces; capability is verified when you start.'})
    return {'platform':platform.system(),'checks':checks,'software_ready':bool(tshark and model_ready and driver),
            'replay_ready':bool(tshark and model_ready),'hardware_verified':False}
