"""Local-only live API. No network-control or arbitrary command endpoint."""
import re
from urllib.parse import urlsplit
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from typing import Literal
from backend.live.capture import interfaces
from backend.live.requirements import requirements


def local_only(request:Request):
    allowed={'localhost','127.0.0.1','::1','testserver'}
    if request.url.hostname not in allowed or request.client and request.client.host not in allowed|{'testclient'}:
        raise HTTPException(403,'Live monitoring is available only from this computer.')
    origin=request.headers.get('origin')
    if origin:
        parsed=urlsplit(origin)
        if parsed.scheme not in {'http','https'} or parsed.netloc!=request.url.netloc:
            raise HTTPException(403,'Cross-origin live requests are not permitted.')
    if request.headers.get('sec-fetch-site')=='cross-site':raise HTTPException(403,'Cross-site live requests are not permitted.')


def mac(value):
    value=value.lower()
    if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',value) or int(value[:2],16)&1 or value=='00:00:00:00:00:00':
        raise ValueError('Enter a unicast BSSID such as 02:11:22:33:44:55.')
    return value


class Start(BaseModel):
    mode:Literal['live','replay']='live'
    interface:str=Field(default='',max_length=200)
    duration_seconds:int=Field(default=900,ge=10,le=3600)
    authorized:Literal[True]


class Trusted(BaseModel):
    bssid:str
    ssid:str=Field(min_length=1,max_length=32)
    security:Literal['any','open','encrypted']='any'
    channel:int|None=Field(default=None,ge=1,le=233)
    _mac=field_validator('bssid')(mac)


def router():
    api=APIRouter(prefix='/api/live',dependencies=[Depends(local_only)])
    def live(request):return request.app.state.live
    @api.get('/requirements')
    def prerequisites(request:Request):
        return requirements(request.app.state.service.model_info['ready'])
    @api.get('/interfaces')
    def available():
        try:return interfaces()
        except Exception as exc:return {'items':[],'warning':str(exc)}
    @api.get('/status')
    def status(request:Request):return live(request).status()
    @api.post('/start',status_code=202)
    def start(body:Start,request:Request):
        try:return live(request).start(body.mode,body.interface,body.duration_seconds)
        except ValueError as exc:raise HTTPException(409,str(exc)) from exc
    @api.post('/stop')
    def stop(request:Request):return live(request).stop()
    @api.get('/trusted')
    def trusted(request:Request):return live(request).store.trusted()
    @api.put('/trusted')
    def put(body:Trusted,request:Request):
        try:return live(request).change_trusted(item=body.model_dump())
        except ValueError as exc:raise HTTPException(409,str(exc)) from exc
    @api.delete('/trusted/{bssid}')
    def remove(bssid:str,request:Request):
        try:return live(request).change_trusted(bssid=mac(bssid))
        except ValueError as exc:raise HTTPException(409,str(exc)) from exc
    @api.get('/audit')
    def audit(request:Request):return live(request).store.audit()
    return api
