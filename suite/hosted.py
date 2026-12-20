"""Own one hosted Streamlit process at a time to bound Free-plan memory usage."""
import asyncio
import os
import tempfile
import psutil
import time
from urllib.parse import urlsplit
from suite.launch import ROOT,PROJECTS,PORTS,python_for

class HostedModules:
    def __init__(self,client,ports=None):
        self.client=client;self.ports=ports or PORTS;self.active=None;self.process=None;self.log=None;self.lock=asyncio.Lock()

    async def stop(self):
        if self.process is not None and self.process.returncode is None:
            try:descendants=psutil.Process(self.process.pid).children(recursive=True)
            except psutil.Error:descendants=[]
            for child in reversed(descendants):
                try:child.terminate()
                except psutil.Error:pass
            self.process.terminate()
            try:await asyncio.wait_for(self.process.wait(),8)
            except asyncio.TimeoutError:self.process.kill();await self.process.wait()
            for child in descendants:
                try:
                    if child.is_running():child.kill()
                except psutil.Error:pass
        self.process=None;self.active=None
        if self.log is not None:self.log.close();self.log=None

    async def ensure(self,module,activate=False):
        if module not in PROJECTS:return False
        async with self.lock:
            if self.active==module and self.process is not None and self.process.returncode is None:return True
            # Background reconnects must never switch the active workspace.
            if not activate:return False
            await self.stop()
            origin=urlsplit(os.environ['SUITE_PUBLIC_ORIGIN']);env=os.environ.copy()
            env.pop('SUITE_AUTH_USER',None);env.pop('SUITE_AUTH_PASSWORD',None)
            env.update(SUITE_ACTIVE='1',DEVSECOPS_ZIP_COMPRESSED=str(64*1024*1024),DEVSECOPS_ZIP_EXPANDED=str(128*1024*1024),DEVSECOPS_ZIP_FILE_BYTES=str(16*1024*1024),DEVSECOPS_ZIP_ENTRIES='2000')
            command=[str(python_for(module)),'-m','streamlit','run','app.py','--server.address','127.0.0.1','--server.port',str(self.ports[module]),'--server.baseUrlPath',module,'--server.headless','true','--server.fileWatcherType','none','--browser.gatherUsageStats','false','--server.maxUploadSize','64','--browser.serverAddress',origin.hostname,'--browser.serverPort',str(origin.port or 443),'--theme.primaryColor','#0F766E','--theme.backgroundColor','#F8FAFC','--theme.secondaryBackgroundColor','#FFFFFF','--theme.textColor','#0F172A']
            self.log=tempfile.TemporaryFile()
            self.process=await asyncio.create_subprocess_exec(*command,cwd=ROOT/PROJECTS[module],env=env,stdout=self.log,stderr=asyncio.subprocess.STDOUT)
            deadline=time.monotonic()+180
            try:
                while time.monotonic()<deadline:
                    if self.process.returncode is not None:break
                    try:
                        r=await self.client.get(f'http://127.0.0.1:{self.ports[module]}/{module}/_stcore/health',timeout=2)
                        if r.status_code==200:self.active=module;return True
                    except Exception:pass
                    await asyncio.sleep(.25)
            except BaseException:
                await self.stop();raise
            await self.stop();return False
