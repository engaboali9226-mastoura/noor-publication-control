"""Offline adversarial tests. No credentials or network operations are allowed."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock
import publish_attestation as p

FIXTURE_OLD = 'name: NOOR Live Release Attestation\n\non:\n  push:\n    branches:\n      - product/noor-personal-mvp\n  workflow_dispatch:\n\npermissions:\n  contents: read\n\n# Newer releases supersede pending checks against obsolete commit IDs.\nconcurrency:\n  group: noor-live-release-attestation\n  cancel-in-progress: true\n\njobs:\n  verify-live:\n    name: Verify public Render release fingerprint and static routes\n    runs-on: ubuntu-latest\n    timeout-minutes: 12\n    steps:\n      - name: Await verified published SHA without account access\n        env:\n          EXPECTED_SHA: ${{ github.sha }}\n          ORIGIN: https://noor-personal.onrender.com\n        shell: bash\n        run: |\n          set -euo pipefail\n          if [[ ! "$EXPECTED_SHA" =~ ^[a-f0-9]{40}$ ]]; then\n            echo "::error::Invalid expected Git SHA from GitHub."\n            exit 1\n          fi\n\n          # Only GET/HEAD public URLs. No cookies, credentials, user data or deployment tokens.\n          matched=0\n          for attempt in $(seq 1 12); do\n            headers="$(mktemp)"\n            status="$(curl --silent --show-error --head --connect-timeout 10 --max-time 25 --dump-header "$headers" --output /dev/null --write-out \'%{http_code}\' "$ORIGIN/healthz")" || status="000"\n            actual="$(tr -d \'\\r\' < "$headers" | awk \'tolower($1)=="x-noor-release-sha:" {print $2}\' | tail -n 1)"\n            rm -f "$headers"\n            echo "NOOR live attestation attempt $attempt: HTTP $status; revision ${actual:-missing}"\n            if [[ "$status" == "200" && "$actual" == "$EXPECTED_SHA" ]]; then\n              matched=1\n              break\n            fi\n            if [[ "$attempt" != "12" ]]; then sleep 20; fi\n          done\n          if [[ "$matched" != "1" ]]; then\n            echo "::error::Render LIVE Git SHA did not match the canonical branch within the bounded probe. Release remains unverified; inspect service deploy history."\n            exit 1\n          fi\n\n          echo "NOOR deployment revision matches canonical commit: $EXPECTED_SHA"\n          for resource in "/" "/noor-personal" "/noor-service-worker.js" "/noor.webmanifest"; do\n            accept="text/html"\n            if [[ "$resource" == "/noor-service-worker.js" ]]; then accept="text/javascript"; fi\n            if [[ "$resource" == "/noor.webmanifest" ]]; then accept="application/manifest+json"; fi\n            code="$(curl --silent --show-error --connect-timeout 10 --max-time 25 --location --header "Accept: $accept" --output /dev/null --write-out \'%{http_code}\' "$ORIGIN$resource")"\n            echo "NOOR public route $resource: HTTP $code"\n            if [[ "$code" != "200" ]]; then\n              echo "::error::Unexpected status on $resource; Render live acceptance is not complete."\n              exit 1\n            fi\n          done\n          echo "NOOR public release attestation PASS (not an authenticated mobile acceptance test)."\n'
FIXTURE_PATCH = 'diff --git a/.github/workflows/noor-live-release-attestation-r292.yml b/.github/workflows/noor-live-release-attestation-r292.yml\nindex 71b45c2ad9e3a2789f461b82d4ec9a968e97108c..06eda9e39d743836ec1246543c0d1b003cbe6d7a 100644\n--- a/.github/workflows/noor-live-release-attestation-r292.yml\n+++ b/.github/workflows/noor-live-release-attestation-r292.yml\n@@ -23,7 +23,7 @@ jobs:\n       - name: Await verified published SHA without account access\n         env:\n           EXPECTED_SHA: ${{ github.sha }}\n-          ORIGIN: https://noor-personal.onrender.com\n+          ORIGIN: https://noor-platform-rc3o.onrender.com\n         shell: bash\n         run: |\n           set -euo pipefail\n'
FIXTURE_RAW = 'tree 07981a2617ce319f33d95cdf0957a264942a5eb9\nparent fa2cc2285a5a4a63cac02b241e023cc3bf300140\nauthor NOOR Chat Assistant <noor-chat-assistant@users.noreply.github.com> 1797023194 +0000\ncommitter NOOR Chat Assistant <noor-chat-assistant@users.noreply.github.com> 1797023194 +0000\n\nfix(ci): attest the approved NOOR Render origin\n'

ROOT = Path(__file__).resolve().parents[1]

class Controls(unittest.TestCase):
    def setUp(self):
        self.network = patch('urllib.request.OpenerDirector.open', side_effect=AssertionError('Network is forbidden'))
        self.network.start()
        self.addCleanup(self.network.stop)

    def permission_record(self, **overrides):
        statement = {'state': 'APPROVED_WORKFLOWS_WRITE_VERIFIED', 'app_id': p.PUBLISHER_APP_ID,
                     'installation_id': p.PUBLISHER_INSTALLATION_ID, 'target': p.NOOR,
                     'candidate': p.OBJECT, 'permissions': p.PUBLISHER_PERMISSIONS,
                     'repository_scope': [p.NOOR]}
        statement.update(overrides)
        body = 'Synthetic fixture, not actual owner authority.\n```json\n' + json.dumps(statement,sort_keys=True) + '\n```\n'
        return {'id': 123, 'issue_url': f'{p.API}/repos/{p.NOOR}/issues/303',
                'user': {'id': p.OWNER_ID, 'login': p.OWNER}, 'body': body}

    def verify_record(self, record, expected_hash=None):
        expected_hash = expected_hash or p.digest(record['body'].encode())
        with patch.object(p,'WORKFLOW_AUTHORITY_COMMENT',123), patch.object(p,'WORKFLOW_AUTHORITY_SHA256',expected_hash), patch.object(p,'api',return_value=record):
            p.verify_permission_authority('synthetic-read-token')

    def contract(self):
        return p.manifest(99999, 1000, 'a'*40, 'b'*32, 2000, 'c'*64)

    def approval(self, contract):
        return [{'state':'approved', 'user':{'id':p.OWNER_ID,'login':p.OWNER},
                 'environments':[{'id':p.ENV_ID}], 'comment':p.approval_text(contract)}]

    def test_01_exact_candidate_and_ledger_pins(self):
        self.assertEqual(p.BASE,'fa2cc2285a5a4a63cac02b241e023cc3bf300140')
        self.assertEqual(p.OBJECT,'436779d308b56a585ba718bb1dbdf83f6e963051')
        self.assertEqual(p.TREE,'07981a2617ce319f33d95cdf0957a264942a5eb9')
        self.assertEqual(p.LEDGER_BASE,'a1baab0ddee06deb613cbb1d39a2ae6a656f7788')
        self.assertEqual(p.EVIDENCE_COMMENT,7634971077)
        self.assertEqual(p.DEST,'refs/heads/pub/'+p.OBJECT[:12])
        self.assertEqual(p.KEY,'attestation-436779d308b5.json')

    def test_02_actual_evidence_hashes(self):
        body='````diff\n'+FIXTURE_PATCH+'````\n```\n'+FIXTURE_RAW+'```\n'
        record={'id':p.EVIDENCE_COMMENT,'issue_url':f'{p.API}/repos/{p.NOOR}/issues/303','body':body}
        with patch.object(p,'api',return_value=record):
            diff,raw=p.read_evidence('test')
        self.assertEqual(p.digest(diff),p.DIFF)
        self.assertEqual(p.digest(raw),p.RAW_COMMIT_SHA256)
        self.assertEqual(hashlib.sha1(b'commit '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),p.OBJECT)

    def test_03_tampered_evidence_is_rejected(self):
        for patch_body,raw in [(FIXTURE_PATCH.replace('rc3o','evil'),FIXTURE_RAW),(FIXTURE_PATCH,FIXTURE_RAW+'x\n')]:
            with self.subTest(raw=raw[-8:]):
                record={'id':p.EVIDENCE_COMMENT,'issue_url':f'{p.API}/repos/{p.NOOR}/issues/303',
                        'body':'````diff\n'+patch_body+'````\n```\n'+raw+'```\n'}
                with patch.object(p,'api',return_value=record),self.assertRaises(RuntimeError):
                    p.read_evidence('test')

    def test_04_unset_authority_blocks_before_api(self):
        with patch.object(p,'WORKFLOW_AUTHORITY_COMMENT',0),patch.object(p,'WORKFLOW_AUTHORITY_SHA256',''),patch.object(p,'api') as api,self.assertRaisesRegex(RuntimeError,'live execution is disabled'):
            p.verify_permission_authority('test')
        api.assert_not_called()

    def test_05_all_live_modes_fail_before_api_or_subprocess(self):
        for mode in ['permission-preflight','prepare','authorize','publish']:
            with self.subTest(mode=mode),patch.object(p,'WORKFLOW_AUTHORITY_COMMENT',0),patch.object(p,'WORKFLOW_AUTHORITY_SHA256',''),patch.object(p.sys,'argv',['publisher',mode]),patch.dict(os.environ,{},clear=True),patch.object(p,'api') as api,patch.object(p,'run') as run,self.assertRaisesRegex(RuntimeError,'live execution is disabled'):
                p.main()
            api.assert_not_called(); run.assert_not_called()

    def test_06_direct_publish_cannot_skip_authority(self):
        with patch.object(p,'WORKFLOW_AUTHORITY_COMMENT',0),patch.object(p,'WORKFLOW_AUTHORITY_SHA256',''),patch.object(p,'api') as api,patch.object(p,'append_record') as append,self.assertRaises(RuntimeError):
            p.publish({},'test','test','test',p.PUBLISHER_APP_ID)
        api.assert_not_called(); append.assert_not_called()

    def test_52_pinned_authority_matches_contract(self):
        self.assertEqual(p.WORKFLOW_AUTHORITY_COMMENT,7647639493)
        self.assertEqual(p.WORKFLOW_AUTHORITY_SHA256,'623d1a19c86bae9225491cfe61720d7bbfb93c98846dd95eaa3850baf4c50687')
        c = p.manifest(99999,1000,'a'*40,'b'*32,2000,'c'*64)
        self.assertEqual(c['workflow_authority_comment'],p.WORKFLOW_AUTHORITY_COMMENT)
        self.assertEqual(c['workflow_authority_sha256'],p.WORKFLOW_AUTHORITY_SHA256)

    def test_07_qualification_is_readonly_and_separate(self):
        with patch.object(p.sys,'argv',['publisher','qualify']),patch.dict(os.environ,{'GH_READ_TOKEN':'synthetic'},clear=True),patch.object(p,'qualify_closed_window') as q,patch.object(p,'verify_permission_authority') as a:
            p.main()
        q.assert_called_once_with('synthetic'); a.assert_not_called()

    def test_08_valid_synthetic_admin_record(self):
        self.verify_record(self.permission_record())

    def test_09_wrong_owner_record_is_rejected(self):
        for user in [{'id':1,'login':p.OWNER},{'id':p.OWNER_ID,'login':'someone-else'}]:
            r=self.permission_record(); r['user']=user
            with self.subTest(user=user),self.assertRaises(RuntimeError): self.verify_record(r)

    def test_10_wrong_source_record_is_rejected(self):
        for key,value in [('id',456),('issue_url',f'{p.API}/repos/{p.NOOR}/issues/298')]:
            r=self.permission_record(); r[key]=value
            with self.subTest(key=key),self.assertRaises(RuntimeError): self.verify_record(r)

    def test_11_modified_authority_body_is_rejected(self):
        r=self.permission_record(); old=p.digest(r['body'].encode()); r['body']+='changed'
        with self.assertRaisesRegex(RuntimeError,'record changed'): self.verify_record(r,old)

    def test_12_wrong_candidate_or_installation_is_rejected(self):
        for delta in [{'candidate':'0'*40},{'installation_id':1},{'app_id':1},{'target':p.CONTROL}]:
            with self.subTest(delta=delta),self.assertRaises(RuntimeError): self.verify_record(self.permission_record(**delta))

    def test_13_missing_or_extra_permissions_are_rejected(self):
        for perms in [{'contents':'write'},{'contents':'write','workflows':'read'},{**p.PUBLISHER_PERMISSIONS,'administration':'write'}]:
            with self.subTest(perms=perms),self.assertRaises(RuntimeError): self.verify_record(self.permission_record(permissions=perms))

    def test_14_broader_scope_or_pending_record_is_rejected(self):
        for delta in [{'repository_scope':[p.NOOR,p.LEDGER]},{'repository_scope':[]},{'state':'PROPOSED'}]:
            with self.subTest(delta=delta),self.assertRaises(RuntimeError): self.verify_record(self.permission_record(**delta))

    def test_15_duplicate_authority_blocks_are_rejected(self):
        r=self.permission_record(); r['body']+=r['body']
        with self.assertRaises(RuntimeError): self.verify_record(r)

    def test_16_unknown_modes_fail_closed(self):
        for args in [[],['issue'],['qualify','extra']]:
            with self.subTest(args=args),patch.object(p.sys,'argv',['publisher']+args),self.assertRaises(RuntimeError): p.main()

    def test_17_all_seven_historical_windows_rejected(self):
        self.assertEqual(len(p.HISTORICAL_WINDOWS),7)
        self.assertIn(29319210,p.HISTORICAL_WINDOWS)
        for window in p.HISTORICAL_WINDOWS:
            with self.subTest(window=window),self.assertRaises(RuntimeError):
                p.manifest(window,1000,'a'*40,'b'*32,2000,'c'*64)
            with patch.object(p,'api') as api,self.assertRaises(RuntimeError): p.window_snapshot(window,'test')
            api.assert_not_called()

    def test_18_production_drift_and_existing_ref_block(self):
        p.ensure_no_drift({p.PRODUCT:p.BASE})
        for refs in [{},{p.PRODUCT:'f'*40},{p.PRODUCT:p.BASE,p.DEST:p.OBJECT}]:
            with self.subTest(refs=refs),self.assertRaises(RuntimeError): p.ensure_no_drift(refs)

    def test_19_manifest_binds_permissions_and_new_identity(self):
        c=self.contract()
        self.assertEqual(c['publisher_permissions'],{'contents':'write','workflows':'write'})
        self.assertEqual(c['publisher_installation_id'],190873420)
        self.assertEqual(c['ref'],p.DEST)
        self.assertIn('workflow_authority_sha256',c)
        self.assertTrue(p.approval_text(c).startswith('APPROVE NOOR ATTESTATION '))

    def test_20_exact_owner_manifest_approval_passes(self):
        c=self.contract(); p.verify_approval(c,self.approval(c),1900)

    def test_21_wrong_approval_identity_or_text_is_rejected(self):
        c=self.contract()
        bads=[]
        for k,v in [('state','rejected'),('comment','APPROVE NOOR Q2 old')]:
            h=self.approval(c); h[0][k]=v; bads.append(h)
        h=self.approval(c); h[0]['user']['id']=1; bads.append(h)
        h=self.approval(c); h[0]['environments']=[{'id':1}]; bads.append(h)
        bads.extend([[],self.approval(c)*2])
        for h in bads:
            with self.subTest(history=h),self.assertRaises(RuntimeError): p.verify_approval(c,h,1900)

    def test_22_expired_or_excess_lifetime_is_rejected(self):
        c=self.contract()
        for now in [2000,2001,-2000]:
            with self.subTest(now=now),self.assertRaises(RuntimeError): p.verify_approval(c,self.approval(c),now)

    def test_23_manifest_change_invalidates_approval(self):
        c=self.contract(); h=self.approval(c); c['publisher_permissions']={'contents':'write'}
        with self.assertRaises(RuntimeError): p.verify_approval(c,h,1900)

    def test_24_context_rejects_manual_actor_or_rerun(self):
        env={'GITHUB_REPOSITORY':p.CONTROL,'GITHUB_REF':'refs/heads/main','GITHUB_ACTOR':p.BOT,
             'GITHUB_TRIGGERING_ACTOR':p.BOT,'GITHUB_RUN_ATTEMPT':'1','GITHUB_RUN_ID':'1000','GITHUB_SHA':'a'*40}
        with patch.dict(os.environ,env,clear=True): self.assertEqual(p.context(),(1000,'a'*40))
        for delta in [{'GITHUB_ACTOR':p.OWNER},{'GITHUB_RUN_ATTEMPT':'2'},{'GITHUB_TRIGGERING_ACTOR':p.OWNER},{'GITHUB_REF':'refs/heads/other'}]:
            with self.subTest(delta=delta),patch.dict(os.environ,{**env,**delta},clear=True),self.assertRaises(RuntimeError): p.context()

    def test_25_token_repository_scope_rejects_extra_repo(self):
        for data in [{'total_count':2,'repositories':[{'full_name':p.NOOR},{'full_name':p.CONTROL}]},
                     {'total_count':1,'repositories':[{'full_name':p.CONTROL}]}]:
            with patch.object(p,'api',return_value=data),self.assertRaises(RuntimeError): p.scoped_token('test',p.NOOR)
        with patch.object(p,'api',return_value={'total_count':1,'repositories':[{'full_name':p.NOOR}]}): p.scoped_token('test',p.NOOR)

    def test_26_uncertain_outcome_requires_reconciliation(self):
        exact={'base':p.BASE,'destination':p.OBJECT}
        self.assertEqual(p.classify(0,exact),'verified')
        for code,obs in [(1,exact),(None,exact),(0,None),(0,{'base':'f'*40,'destination':p.OBJECT})]:
            self.assertEqual(p.classify(code,obs),'requires-reconciliation')

    def test_27_existing_reservation_cannot_be_overwritten(self):
        with patch.object(p,'ledger_ref',return_value=p.LEDGER_BASE),patch.object(p,'path_exists',return_value=True),patch.object(p,'git') as git,self.assertRaises(RuntimeError):
            p.append_record(Path('/unused'),p.RESERVATION,{}, {})
        git.assert_not_called()

    def test_28_old_ledger_paths_are_not_writable(self):
        with patch.object(p,'ledger_ref',return_value=p.LEDGER_BASE),patch.object(p,'git') as git,self.assertRaises(RuntimeError):
            p.append_record(Path('/unused'),'reservations/q2-434c9d169837.json',{}, {})
        git.assert_not_called()

    def test_29_outcome_requires_exact_reservation(self):
        with patch.object(p,'ledger_ref',return_value='a'*40),patch.object(p,'path_exists',return_value=False),patch.object(p,'git') as git,self.assertRaises(RuntimeError):
            p.append_record(Path('/unused'),p.OUTCOME,{'reservation_commit':'b'*40}, {})
        git.assert_not_called()

    def test_30_invalid_or_naive_window_timestamps_rejected(self):
        for t in ['2026-12-12T00:00:00','not-a-date',None]:
            with self.subTest(value=t),self.assertRaises(RuntimeError): p.rule_epoch(t)

    def test_31_window_revision_or_app_id_drift_rejected(self):
        c=self.contract()
        with patch.object(p,'window_snapshot',return_value=('c'*64,2100)): p.verify_window(c,'test',p.PUBLISHER_APP_ID)
        for snap,app in [(('d'*64,2100),p.PUBLISHER_APP_ID),(('c'*64,1999),p.PUBLISHER_APP_ID),(('c'*64,2100),1)]:
            with self.subTest(snap=snap,app=app),patch.object(p,'window_snapshot',return_value=snap),self.assertRaises(RuntimeError): p.verify_window(c,'test',app)

    def test_32_clean_environment_strips_tokens(self):
        with patch.dict(os.environ,{'LEDGER_TOKEN':'private','PUBLISHER_TOKEN':'private','GH_READ_TOKEN':'private','GITHUB_TOKEN':'private','GIT_CONFIG_COUNT':'3'},clear=True):
            env=p.clean_env()
        for k in ['LEDGER_TOKEN','PUBLISHER_TOKEN','GH_READ_TOKEN','GITHUB_TOKEN','GIT_CONFIG_COUNT']: self.assertNotIn(k,env)
        self.assertEqual(env['GIT_TERMINAL_PROMPT'],'0')

    def test_33_workflow_privilege_separation(self):
        s=(ROOT/'.github/workflows/publish-attestation.yml').read_text()
        self.assertEqual(s.count('permission-workflows: write'),1)
        publisher=s.split('      - name: Issue publisher token')[1].split('      - name: Issue writer token')[0]
        self.assertIn('repositories: noor-platform\n',publisher)
        self.assertIn('permission-contents: write',publisher)
        self.assertIn('permission-workflows: write',publisher)
        writer=s.split('      - name: Issue writer token')[1].split('      - name: Verify app')[0]
        self.assertNotIn('permission-workflows',writer)
        self.assertIn('repositories: noor-publication-ledger',writer)
        self.assertNotIn('permission-administration',s)
        self.assertEqual(s.count('skip-token-revoke: false'),3)

    def test_34_pre_token_gates_order(self):
        s=(ROOT/'.github/workflows/publish-attestation.yml').read_text()
        self.assertLess(s.index('publish_attestation.py permission-preflight'),s.index('id: dispatcher'))
        self.assertLess(s.index('publish_attestation.py authorize'),s.index('id: publisher'))
        self.assertLess(s.index('publish_attestation.py authorize'),s.index('PUBLISHER_KEY:'))
        self.assertIn('environment: noor-publication',s)

    def test_35_qualification_has_no_secrets_or_app_tokens(self):
        s=(ROOT/'.github/workflows/qualify-attestation.yml').read_text()
        for banned in ['secrets.','create-github-app-token','permission-contents: write','workflow_dispatch','publish_attestation.py publish','pull_request_target']:
            self.assertNotIn(banned,s)
        self.assertIn('issues: read',s)
        self.assertIn('publish_attestation.py qualify',s)

    def test_36_no_generic_candidate_or_ref_input(self):
        s=(ROOT/'.github/workflows/publish-attestation.yml').read_text()
        inputs=s.split('    inputs:\n')[1].split('permissions:')[0]
        self.assertIn('      mode:',inputs)
        self.assertIn('      window_ruleset_id:',inputs)
        for x in ['      candidate:','      ref:','      token:','      repository:','      sha:']: self.assertNotIn(x,inputs)
        self.assertNotIn('  push:',s)
        self.assertIn('cancel-in-progress: false',s)

    def test_37_actual_target_workflow_stays_readonly(self):
        new=FIXTURE_OLD.replace('https://noor-personal.onrender.com','https://noor-platform-rc3o.onrender.com')
        self.assertIn('permissions:\n  contents: read',new)
        self.assertNotIn('permission-workflows',new)
        self.assertNotIn('secrets.',new)
        self.assertIn('EXPECTED_SHA: ${{ github.sha }}',new)

class Reconstruction(unittest.TestCase):
    def git(self,where,*args):
        env={'PATH':os.environ['PATH'],'HOME':str(where),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
             'GIT_AUTHOR_NAME':'Synthetic Test','GIT_AUTHOR_EMAIL':'test@example.invalid','GIT_COMMITTER_NAME':'Synthetic Test',
             'GIT_COMMITTER_EMAIL':'test@example.invalid','GIT_AUTHOR_DATE':'2026-12-12T00:00:00Z','GIT_COMMITTER_DATE':'2026-12-12T00:00:00Z'}
        r=subprocess.run(['git',*args],cwd=where,env=env,capture_output=True,timeout=10)
        if r.returncode: raise RuntimeError(r.stderr.decode())
        return r.stdout

    def exercise(self,extra=False,new_blob=None):
        with tempfile.TemporaryDirectory(prefix='noor-synthetic-checkout-') as temp:
            root=Path(temp); origin=root/'origin'; origin.mkdir()
            self.git(origin,'init','--quiet')
            f=origin/p.EXPECTED_FILE; f.parent.mkdir(parents=True); f.write_text(FIXTURE_OLD)
            (origin/'unchanged.txt').write_text('Synthetic unrelated content must survive.\n')
            self.git(origin,'add','.'); self.git(origin,'commit','--quiet','-m','fixture base')
            base=self.git(origin,'rev-parse','HEAD').decode().strip()
            f.write_text(FIXTURE_OLD.replace('https://noor-personal.onrender.com','https://noor-platform-rc3o.onrender.com'))
            if extra: (origin/'unexpected.txt').write_text('unauthorized extra file\n')
            self.git(origin,'add','.'); self.git(origin,'commit','--quiet','-m','fixture candidate')
            obj=self.git(origin,'rev-parse','HEAD').decode().strip()
            tree=self.git(origin,'rev-parse','HEAD^{tree}').decode().strip()
            diff=self.git(origin,'diff','--binary','--no-ext-diff','--no-textconv','--full-index',base,obj)
            raw=self.git(origin,'cat-file','commit',obj)
            checkout=root/'checkout'; checkout.mkdir()
            real_git=p.git
            def isolated_git(where,*args,**kwargs):
                if args[0]=='fetch':
                    self.assertEqual(args,('fetch','--quiet','--depth=1','--no-tags','origin',base))
                    return self.git(where,'fetch','--quiet','--depth=1','--no-tags',str(origin),base)
                self.assertNotIn(args[0],['push','ls-remote'])
                return real_git(where,*args,**kwargs)
            pins={'BASE':base,'OBJECT':obj,'TREE':tree,'DIFF':p.digest(diff),'RAW_COMMIT_SHA256':p.digest(raw)}
            if new_blob is not None: pins['NEW_BLOB']=new_blob
            with patch.multiple(p,**pins),patch.object(p,'read_evidence',return_value=(diff,raw)),patch.object(p,'git',side_effect=isolated_git),patch('urllib.request.OpenerDirector.open',side_effect=AssertionError('No network')):
                result=p.checkout_candidate(checkout,'synthetic-token')
            self.assertEqual(self.git(result,'cat-file','commit',obj),raw)
            self.assertEqual(self.git(result,'rev-parse',p.SOURCE).decode().strip(),obj)
            self.assertEqual(self.git(result,'remote','get-url','--push','origin').decode().strip(),'no_push://noor-personal-dev')
            self.assertEqual((result/'unchanged.txt').read_text(),'Synthetic unrelated content must survive.\n')

    def test_38_full_synthetic_checkout_reconstructs_exact_candidate(self): self.exercise()
    def test_39_extra_file_is_rejected_even_with_consistent_digest(self):
        with self.assertRaisesRegex(RuntimeError,'only the attestation'): self.exercise(extra=True)
    def test_40_wrong_blob_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'blob identity'): self.exercise(new_blob='0'*40)

class ClosedWindow(unittest.TestCase):
    def fixtures(self):
        active={p.GUARD_ID,28172272,28172294,28851109,20030660}
        listing=[{'id':x,'enforcement':'active'} for x in sorted(active)]+[{'id':x,'enforcement':'disabled'} for x in sorted(p.HISTORICAL_WINDOWS)]
        guard={'id':p.GUARD_ID,'target':'branch','enforcement':'active',
               'conditions':{'ref_name':{'include':['~ALL'],'exclude':sorted(p.GUARD_EXCLUSIONS)}},
               'rules':[{'type':'creation'}],'bypass_actors':[]}
        protected={i:{'id':i,'target':'branch','enforcement':'active',
                      'conditions':{'ref_name':{'include':[p.PRODUCT],'exclude':[]}},
                      'rules':[{'type':'deletion'}],'bypass_actors':[]} for i in [28172272,20030660]}
        hashes={i:p.digest(p.canonical({k:r[k] for k in p.RULE_FIELDS})) for i,r in protected.items()}
        return listing,guard,protected,hashes

    def qualify(self,listing,guard,protected,hashes):
        responses={f'/repos/{p.NOOR}':{'id':1284723703,'full_name':p.NOOR,'clone_url':p.REMOTE,'archived':False},
                   f'/repos/{p.NOOR}/rulesets?per_page=100':listing,
                   f'/repos/{p.NOOR}/rulesets/{p.GUARD_ID}':guard}
        responses.update({f'/repos/{p.NOOR}/rulesets/{i}':r for i,r in protected.items()})
        with patch.object(p,'api',side_effect=lambda path,token:responses[path]),patch.object(p,'PROTECTED_RULE_DIGESTS',hashes),patch.object(p,'read_target',return_value={p.PRODUCT:p.BASE}),patch.object(p,'check_ledger_available') as ledger,patch.object(p,'checkout_candidate',return_value=Path('/synthetic')) as checkout,patch.object(p,'install_policy') as install,patch.object(p,'append_record') as append,patch.object(p,'run') as run:
            p.qualify_closed_window('synthetic')
            self.assertEqual((ledger.call_count,checkout.call_count,install.call_count),(1,1,1))
            append.assert_not_called(); run.assert_not_called()

    def test_41_closed_window_qualification_never_calls_publication(self): self.qualify(*self.fixtures())
    def test_42_reopened_historical_window_rejected(self):
        for wid in p.HISTORICAL_WINDOWS:
            a,b,c,d=self.fixtures()
            for rule in a:
                if rule['id']==wid: rule['enforcement']='active'
            with self.subTest(window=wid),self.assertRaises(RuntimeError): self.qualify(a,b,c,d)
    def test_43_unexpected_active_rule_rejected(self):
        a,b,c,d=self.fixtures(); a.append({'id':99999,'enforcement':'active'})
        with self.assertRaises(RuntimeError): self.qualify(a,b,c,d)
    def test_44_guard_exception_must_remain_closed(self):
        a,b,c,d=self.fixtures(); b['conditions']['ref_name']['exclude'].append(p.DEST)
        with self.assertRaises(RuntimeError): self.qualify(a,b,c,d)
    def test_45_permanent_guard_bypass_rejected(self):
        a,b,c,d=self.fixtures(); b['bypass_actors']=[{'actor_id':p.PUBLISHER_APP_ID}]
        with self.assertRaises(RuntimeError): self.qualify(a,b,c,d)
    def test_46_changed_protected_rules_rejected(self):
        a,b,c,d=self.fixtures(); c[20030660]['rules'].append({'type':'creation'})
        with self.assertRaises(RuntimeError): self.qualify(a,b,c,d)

    def history(self,changes,parents=None):
        commits=[str(n+1)*40 for n in range(len(changes))]
        head=commits[-1] if commits else p.LEDGER_BASE
        def fake_git(repo,*args,**kw):
            if args[0] in ['fetch','merge-base']: return b''
            if args[:2]==('rev-parse','FETCH_HEAD'): return (head+'\n').encode()
            if args[:2]==('rev-list','--reverse'): return ('\n'.join(commits)+'\n').encode() if commits else b''
            if args[:2]==('rev-list','--parents'):
                i=commits.index(args[-1]); prev=commits[i-1] if i else p.LEDGER_BASE
                ps=parents[i] if parents is not None else [prev]
                return (' '.join([commits[i],*ps])+'\n').encode()
            if args[:2]==('diff','--name-status'):
                i=commits.index(args[-1]); return (changes[i]+'\n').encode()
            raise AssertionError(args)
        with patch.object(p,'git',side_effect=fake_git): return p.ledger_ref(Path('/synthetic'))

    def test_47_ledger_append_only_new_records_pass(self):
        self.assertEqual(self.history(['A\t'+p.RESERVATION,'A\t'+p.OUTCOME]),'2'*40)
    def test_48_old_q2_records_cannot_be_added_after_baseline(self):
        with self.assertRaises(RuntimeError): self.history(['A\treservations/q2-434c9d169837.json'])
    def test_49_modified_or_duplicate_ledger_records_rejected(self):
        for changes in [['M\t'+p.RESERVATION],['A\t'+p.RESERVATION,'A\t'+p.RESERVATION],['A\t'+p.OUTCOME]]:
            with self.subTest(changes=changes),self.assertRaises(RuntimeError): self.history(changes)
    def test_50_merge_ledger_history_rejected(self):
        with self.assertRaises(RuntimeError): self.history(['A\t'+p.RESERVATION],parents=[[p.LEDGER_BASE,'f'*40]])
    def test_51_repository_identity_is_not_inferred_from_name(self):
        repo={'id':1284723703,'full_name':p.NOOR,'clone_url':p.REMOTE,'archived':False}
        for delta in [{'id':1},{'full_name':p.CONTROL},{'clone_url':'https://example.invalid/repo.git'},{'archived':True}]:
            with self.subTest(delta=delta),patch.object(p,'api',return_value={**repo,**delta}),self.assertRaises(RuntimeError): p.verify_target_metadata('synthetic')

if __name__=='__main__': unittest.main(verbosity=2)
