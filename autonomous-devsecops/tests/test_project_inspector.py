import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from backend.project_inspector import inspect_project, InspectionLimits, save_report, main

ROOT=Path(__file__).resolve().parents[1]


class InspectorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'selected';self.root.mkdir()

    def put(self,path,text=''):
        target=self.root/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(text)
        return target

    def test_demo_actual_metadata(self):
        report=inspect_project(ROOT/'demo_app')
        self.assertEqual(report['status'],'complete')
        self.assertEqual(report['languages'],['Python'])
        self.assertIn('Flask',[f['name'] for f in report['framework_indicators']])
        self.assertIn({'path':'Dockerfile','type':'Dockerfile'},report['deployment_configs'])
        self.assertEqual(report['dependency_manifests'],[{'path':'requirements.txt','ecosystem':'Python/pip'}])
        self.assertNotIn(str(ROOT),json.dumps(report))

    def test_second_project_js_and_no_code_execution(self):
        self.put('src/server.ts','throw new Error("NEVER EXECUTE")')
        self.put('package.json',json.dumps({'dependencies':{'express':'^5.0.0','react':'^19.0.0'},
                                          'scripts':{'postinstall':'touch SHOULD_NOT_EXIST'}}))
        self.put('.github/workflows/check.yml','not executed')
        self.put('Jenkinsfile','error("NEVER EXECUTE")')
        self.put('compose.yaml','services: {}')
        self.put('tests/server.test.ts','invalid code deliberately not imported')
        report=inspect_project(self.root)
        self.assertEqual(report['languages'],['TypeScript'])
        self.assertEqual({f['name'] for f in report['framework_indicators']},{'Express','React'})
        self.assertEqual({f['type'] for f in report['ci_cd_configs']},{'GitHub Actions','Jenkins'})
        self.assertIn('tests/server.test.ts',report['test_files'])
        self.assertIn({'type':'Docker Compose','path':'compose.yaml'},report['deployment_configs'])
        self.assertFalse((self.root/'SHOULD_NOT_EXIST').exists())
        self.assertNotIn('Flask',[f['name'] for f in report['framework_indicators']])

    def test_common_languages_and_static_manifest_indicators(self):
        for path in ('one.py','two.js','three.java','four.c','five.cpp'):self.put(path)
        self.put('pyproject.toml','[project]\ndependencies = ["Django>=5"]\n')
        self.put('pom.xml','<project><groupId>org.springframework.boot</groupId></project>')
        self.put('build.gradle','throw new Exception("not executed")')
        report=inspect_project(self.root)
        self.assertEqual(set(report['languages']),{'Python','JavaScript','Java','C','C++'})
        self.assertEqual({f['name'] for f in report['framework_indicators']},{'Django','Spring'})
        spring=next(f for f in report['framework_indicators'] if f['name']=='Spring')
        self.assertEqual(spring['confidence'],'inferred')

    def test_invalid_and_normalized_paths(self):
        with self.assertRaises(ValueError):inspect_project(self.root/'missing')
        file=self.put('one.py')
        with self.assertRaises(ValueError):inspect_project(file)
        self.assertEqual(inspect_project(self.root/'..'/'selected')['project_id'],inspect_project(self.root)['project_id'])

    def test_exclusions_and_credentials_never_opened(self):
        marker='SYNTHETIC_PRIVATE_MARKER'
        for path in ('.env','.env.example','credentials.json','.npmrc','private.key'):
            self.put(path,marker)
        for folder in ('.git','.venv','node_modules','__pycache__','build','dist'):
            self.put(folder+'/hidden.py',marker)
        self.put('app.py','print("not executed")')
        original=os.open
        def guarded(path,*args,**kwargs):
            if str(path) in ('.env','.env.example','credentials.json','.npmrc','private.key'):
                self.fail('Credential file was opened')
            return original(path,*args,**kwargs)
        with patch('backend.project_inspector.os.open',side_effect=guarded):report=inspect_project(self.root)
        self.assertEqual(report['source_files'],['app.py'])
        self.assertNotIn(marker,json.dumps(report))
        self.assertEqual(report['counts']['manifest_bytes_read'],0)

    def test_symlinks_special_files_and_hardlinks(self):
        outside=Path(self.temp.name)/'outside';outside.mkdir();(outside/'package.json').write_text('{"dependencies":{"react":"1"}}')
        (self.root/'escape').symlink_to(outside,target_is_directory=True)
        (self.root/'requirements.txt').symlink_to(outside/'package.json')
        os.link(outside/'package.json',self.root/'package.json')
        os.mkfifo(self.root/'pipe.py')
        report=inspect_project(self.root)
        self.assertEqual(report['dependency_manifests'],[])
        self.assertEqual(report['source_files'],[])
        self.assertEqual({s['reason'] for s in report['skipped']},{'symbolic_link','special_or_multiply_linked_file'})

    def test_count_size_depth_and_read_limits(self):
        for i in range(3):self.put(f'{i}.py','text')
        report=inspect_project(self.root,InspectionLimits(max_files=1))
        self.assertEqual(report['counts']['files_inspected'],1)
        self.assertEqual(report['status'],'partial')
        self.put('large.py','x'*100)
        self.assertIn('file_size_limit',inspect_project(self.root,InspectionLimits(max_file_bytes=20))['warnings'])
        self.put('nested/deep/app.py')
        self.assertIn('directory_depth_limit',inspect_project(self.root,InspectionLimits(max_depth=1))['warnings'])
        self.put('requirements.txt','Flask>=3.1.3\n')
        self.assertIn('manifest_read_budget',inspect_project(self.root,InspectionLimits(max_total_read_bytes=1))['warnings'])
        self.assertIn('entry_count_limit',inspect_project(self.root,InspectionLimits(max_entries=1))['warnings'])
        with self.assertRaises(ValueError):InspectionLimits(max_files=True)

    def test_inaccessible_file_and_malformed_manifest_are_partial(self):
        self.put('requirements.txt','Flask>=3')
        original=os.open
        def denied(path,*args,**kwargs):
            if str(path)=='requirements.txt':raise PermissionError
            return original(path,*args,**kwargs)
        with patch('backend.project_inspector.os.open',side_effect=denied):report=inspect_project(self.root)
        self.assertIn('inaccessible_or_invalid_encoding',report['warnings'])
        self.put('package.json','{bad')
        self.assertIn('malformed_or_unsupported_manifest',inspect_project(self.root)['warnings'])

    def test_empty_project_has_no_invented_languages(self):
        report=inspect_project(self.root)
        self.assertEqual(report['languages'],[])
        self.assertEqual(report['framework_indicators'],[])

    def test_unique_json_output_and_cli_failure(self):
        self.put('app.py')
        report=inspect_project(self.root)
        first=save_report(report,Path(self.temp.name)/'reports')
        second=save_report(report,first.parent)
        self.assertNotEqual(first,second)
        self.assertEqual(json.loads(first.read_text()),report)
        self.assertEqual(first.stat().st_mode & 0o777,0o600)
        self.assertEqual(main(['--project',str(self.root/'missing')]),2)


class StreamlitDetectionTests(unittest.TestCase):
    def test_streamlit_is_detected_from_actual_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'requirements.txt').write_text('streamlit==1.68.0\nplotly==6.9.0\n')
            result=inspect_project(root)
        self.assertIn('Streamlit',{item['name'] for item in result['framework_indicators']})

if __name__=='__main__':unittest.main()
