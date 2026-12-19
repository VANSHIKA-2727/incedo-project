"""Real local protocol acceptance: synthetic CSV upload, C analysis, CSV/PDF downloads.

Run with Network's Python while suite.launch is running on localhost:8620.
No model/scanner/probe requests. This does not automate a native browser.
"""
import asyncio,json,time,uuid,sys
from pathlib import Path
import httpx2 as httpx
from websockets.asyncio.client import connect
from streamlit.proto.BackMsg_pb2 import BackMsg
from streamlit.proto.ForwardMsg_pb2 import ForwardMsg
from streamlit.proto.WidgetStates_pb2 import WidgetStates
ROOT=Path(__file__).resolve().parents[1]
BASE='http://127.0.0.1:8620'
async def receive(ws,until='script_finished'):
 elements=[];session=None
 while True:
  data=await asyncio.wait_for(ws.recv(),25)
  if not isinstance(data,bytes):continue
  message=ForwardMsg();message.ParseFromString(data);kind=message.WhichOneof('type')
  if kind=='new_session':session=message.new_session.initialize.session_id
  if kind=='delta' and message.delta.WhichOneof('type')=='new_element':
   el=message.delta.new_element;type_=el.WhichOneof('type');value=getattr(el,type_)
   if type_=='exception':raise RuntimeError(value.type+': '+value.message)
   elements.append((type_,value))
  if kind==until:return elements,session,message
async def rerun(ws,state):
 request=BackMsg();request.rerun_script.widget_states.CopyFrom(state);await ws.send(request.SerializeToString());return await receive(ws)
def find(elements,kind,label=None):
 return next(value for key,value in reversed(elements) if key==kind and (label is None or value.label==label))
async def main():
 async with httpx.AsyncClient() as client:
  response=await client.get(BASE+'/telecom/_stcore/health');response.raise_for_status()
  token=client.cookies.get('_streamlit_xsrf','')
  headers={'cookie':'; '.join(f'{k}={v}' for k,v in client.cookies.items())}
  async with connect('ws://127.0.0.1:8620/telecom/_stcore/stream',origin=BASE,subprotocols=['streamlit']+([token] if token else []),additional_headers=headers,max_size=20*1024*1024) as ws:
   state=WidgetStates();elements,session,_=await rerun(ws,state)
   upload=find(elements,'file_uploader');navigation=find(elements,'button_group')
   request=BackMsg();request.file_urls_request.request_id=uuid.uuid4().hex;request.file_urls_request.session_id=session;request.file_urls_request.file_names.append('synthetic.csv');await ws.send(request.SerializeToString())
   _,_,reply=await receive(ws,'file_urls_response');urls=reply.file_urls_response.file_urls[0]
   template=find(elements,'download_button','Dropped-only CSV template')
   csv_response=await client.get(BASE+'/telecom'+template.url);csv_response.raise_for_status();assert csv_response.content.startswith(b'drop_id,')
   data=(ROOT/'telecom-call-analytics/tests/fixtures/normal.csv').read_bytes()
   response=await client.put(BASE+'/telecom'+urls.upload_url,files={'file':('synthetic.csv',data,'text/csv')},headers={'X-Xsrftoken':token});response.raise_for_status()
   wrong=await client.put(BASE+'/network'+urls.upload_url,files={'file':('synthetic.csv',data,'text/csv')},headers={'X-Xsrftoken':token})
   assert wrong.status_code==400,'A session ID from Telecom must not be valid in Network'
   widget=state.widgets.add(id=upload.id);info=widget.file_uploader_state_value.uploaded_file_info.add(name='synthetic.csv',size=len(data),file_id=urls.file_id);info.file_urls.CopyFrom(urls)
   elements,_,_=await rerun(ws,state);button=find(elements,'button','Validate & Run Analysis')
   state.widgets.add(id=button.id,trigger_value=True);elements,_,_=await rerun(ws,state)
   del state.widgets[-1]
   view=state.widgets.add(id=navigation.id);view.string_array_value.data.append('Reports')
   elements,_,_=await rerun(ws,state);button=find(elements,'button','Prepare PDF report')
   state.widgets.add(id=button.id,trigger_value=True);elements,_,_=await rerun(ws,state)
   download=find(elements,'download_button','Download PDF report')
   target=BASE+('/telecom'+download.url if download.url.startswith('/') else '/telecom/'+download.url)
   response=await client.get(target);response.raise_for_status();assert response.content.startswith(b'%PDF-')
   import subprocess,tempfile
   with tempfile.NamedTemporaryFile(suffix='.pdf') as file:
    file.write(response.content);file.flush()
    pages=int(subprocess.check_output([str(ROOT/'telecom-call-analytics/.venv/bin/python'),'-c','from pypdf import PdfReader;import sys;r=PdfReader(sys.argv[1]);assert any("Telecom" in p.extract_text() for p in r.pages);print(len(r.pages))',file.name],text=True))
   result={'upload_status':200,'csv_download_status':csv_response.status_code,'cross_module_session_rejected':True,'analysis':'actual C-backed Streamlit session','pdf_http_status':response.status_code,'pdf_bytes':len(response.content),'pages':pages,'route':download.url,'boundary':'HTTP/WebSocket integration; native browser saving not exercised'}
   print(json.dumps(result))
if __name__=='__main__':asyncio.run(main())
