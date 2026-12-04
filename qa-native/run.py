from datetime import datetime, timezone
import base64
import binascii
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import runpy
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlencode,urlsplit
from urllib.request import Request,urlopen

COMMIT='eec77ea861fcb9357e53a39584ca5e9e1d82e6c5'
TREE='41d06596e611f1d738b41d884f4bb3beb2dd6b73'
TARGET='vip.ucnnn.uc001.macos.tunnel'
HARNESS=Path(__file__).resolve().parent
APP=Path('/Applications/UC001.app')
UA='uc001-native-qualification'
ENV={**os.environ,'GOTOOLCHAIN':'local','GOWORK':'off','GOFLAGS':'-mod=readonly'}


def run(argv,cwd=None,extra=None,timeout=60,data=None):
    env={**ENV,**(extra or {})}
    kw={'input':data} if data is not None else {'stdin':subprocess.DEVNULL}
    try:
        return subprocess.run(list(map(str,argv)),cwd=cwd,env=env,timeout=timeout,capture_output=True,**kw)
    except subprocess.TimeoutExpired as error:
        reason=f'[{Path(str(argv[0])).name} timed out after {timeout}s]'.encode()
        return subprocess.CompletedProcess([str(argv[0])],124,error.stdout or b'',(error.stderr or b'')+b'\n'+reason)


def raw(r):
    return (r.stdout+r.stderr).decode('utf-8',errors='replace').strip()


def must(argv, **kwargs):
    x=run(argv,**kwargs)
    if x.returncode: raise RuntimeError(f'{Path(str(argv[0])).name} exited {x.returncode}: {raw(x)[-3500:]}')
    return x.stdout


def private_url():
    host=os.environ['UC001_RELAY_HOST']
    if not re.fullmatch(r'[a-z0-9-]+\.trycloudflare\.com',host): raise RuntimeError('unexpected relay hostname')
    return 'https://'+host


def request(url,token=None,data=None,extra=None,timeout=30):
    h={'User-Agent':UA,**(extra or {})}
    if token: h['Authorization']='Bearer '+token
    return urlopen(Request(url,data=data,headers=h),timeout=timeout)


def source_input(relay):
    endpoint=os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']; p=urlsplit(endpoint)
    if p.scheme!='https' or not (p.hostname or '').endswith('.actions.githubusercontent.com'):
        raise RuntimeError('invalid Actions OIDC request host')
    q=('&' if p.query else '?')+urlencode({'audience':os.environ['UC001_AUDIENCE']})
    sts=os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']
    for attempt in range(25):
        with request(endpoint+q,sts) as auth:
            jwt=json.load(auth)['value']
        try:
            with request(relay+'/qa/input',jwt,b'',{'Accept-Encoding':'identity'},timeout=35) as download:
                wire=download.read(4*1024**2+1); receipt=download.headers['X-QA-Receipt']
                advertised_sha=download.headers.get('X-QA-Payload-SHA256','')
                advertised_bytes=download.headers.get('X-QA-Payload-Bytes','')
            expected=os.environ['UC001_INPUT_SHA256']
            if advertised_sha!=expected or not re.fullmatch(r'\d{1,7}',advertised_bytes):
                raise ValueError('invalid input framing metadata')
            body=base64.b64decode(wire,validate=True)
            if len(body)!=int(advertised_bytes) or hashlib.sha256(body).hexdigest()!=expected:
                raise ValueError('private input checksum mismatch')
            if not re.fullmatch(r'[A-Za-z0-9_-]{43}',receipt): raise ValueError('invalid receipt authorization')
            return body,receipt
        except HTTPError as e:
            if e.code not in (425,429,502,503,504) or attempt==24:
                raise RuntimeError(f'private input HTTP {e.code}') from None
            time.sleep(4)
        except (ValueError,KeyError,binascii.Error,OSError) as e:
            if attempt==24: raise RuntimeError('source transfer failed integrity checks on retry') from None
            print('retrying_private_source_transfer='+type(e).__name__,flush=True)
            time.sleep(3)


def unpack(body,source):
    with tarfile.open(fileobj=io.BytesIO(body),mode='r:gz') as archive:
        members=archive.getmembers()
        if sorted(m.name for m in members)!=['input.json','source.pack'] or not all(m.isfile() for m in members):
            raise RuntimeError('unexpected input members')
        pack=archive.extractfile('source.pack').read(); manifest=json.load(archive.extractfile('input.json'))
    if manifest['commit']!=COMMIT or manifest['tree']!=TREE or manifest['pack_sha256']!=hashlib.sha256(pack).hexdigest():
        raise RuntimeError('source identity differs')
    source.mkdir()
    must(['git','init','--quiet'],cwd=source)
    must(['git','index-pack','--stdin'],cwd=source,data=pack)
    must(['git','update-ref','refs/heads/main',COMMIT],cwd=source)
    must(['git','symbolic-ref','HEAD','refs/heads/main'],cwd=source)
    assert must(['git','rev-parse','HEAD^{tree}'],cwd=source).decode().strip()==TREE
    seen=set()
    for item in manifest['files']:
        path=PurePosixPath(item['path']); oid=item['sha']; mode=item['mode']
        if path.is_absolute() or '..' in path.parts or '.git' in path.parts or path in seen or mode not in ('100644','100755'):
            raise RuntimeError('unsafe source member')
        expected=must(['git','rev-parse',COMMIT+':'+str(path)],cwd=source).decode().strip()
        if expected!=oid: raise RuntimeError('source object differs')
        target=source.joinpath(*path.parts); target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(must(['git','cat-file','blob',oid],cwd=source));target.chmod(int(mode[-3:],8))
        seen.add(path)
    return len(seen)


def machine_snapshot():
    boot=must(['/usr/sbin/sysctl','-n','kern.boottime']).decode()
    m=re.search(r'\bsec\s*=\s*(\d+)',boot)
    raw_id=must(['/usr/sbin/ioreg','-rd1','-c','IOPlatformExpertDevice']).decode()
    identity=re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"',raw_id)
    listing=run(['/usr/bin/systemextensionsctl','list'],timeout=30)
    text=raw(listing)
    assert m and identity
    return {'boot_epoch':int(m[1]),'vm_sha256':hashlib.sha256(identity[1].encode()).hexdigest(),
            'registry_exit':listing.returncode,'registry_header':text.splitlines()[0] if text else '',
            'rows':[line.strip() for line in text.splitlines() if TARGET in line.split()],
            'registry_stdout':text if not listing.returncode else '',
            'registry_error':text[-1000:] if listing.returncode else '', 'app_exists':APP.is_dir()}


def upload(relay,receipt,stage,**facts):
    payload=json.dumps({'stage':stage,'commit':COMMIT,**facts},ensure_ascii=False).encode()
    with request(relay+'/qa/observation',receipt,payload,{'Content-Type':'application/json'},timeout=25) as res:
        assert res.status==204
    print('native_qa_stage='+stage,flush=True)


def select_xcode(work):
    c=work/'linker-smoke.c'; c.write_text('int main(void) { return 0; }\n')
    paths=[None,*sorted(Path('/Applications').glob('Xcode*.app'),reverse=True)]
    checked=[]
    for app in paths:
        extra={} if app is None else {'DEVELOPER_DIR':str(app/'Contents/Developer')}
        v=run(['xcodebuild','-version'],extra=extra)
        x=run(['xcrun','clang',c,'-Xlinker','-ld_classic','-o',work/'linker-smoke'],extra=extra)
        checked.append({'selected':app.name if app else 'default','version':raw(v),'linker_exit':x.returncode,'linker_error':raw(x)[-650:] if x.returncode else ''})
        if v.returncode==x.returncode==0:
            ENV.update(extra)
            return checked
    raise RuntimeError('No installed Xcode allows the fixed package linker flags: '+json.dumps(checked))


def post_boot(config_path):
    config_path=Path(config_path)
    config=json.loads(config_path.read_text()); before=config['before']
    deadline=time.monotonic()+46*60
    while time.monotonic()<deadline:
        try:
            after=machine_snapshot()
            if before['vm_sha256']!=after['vm_sha256'] or before['boot_epoch']>after['boot_epoch']:
                raise SystemExit('Boot comparison rejected')
            if after['registry_exit']:
                time.sleep(4)
                continue
            if before['boot_epoch']==after['boot_epoch']:
                upload(config['relay'],config['receipt'],'reporter-preflight',snapshot=after,same_vm=True,new_boot=False)
                config_path.with_name('ready').touch(mode=0o600)
                return
            upload(config['relay'],config['receipt'],'post-reboot',snapshot=after,same_vm=True,new_boot=True,
                   before_registration_count=config['registration_count'])
            Path('/Library/LaunchDaemons/vip.ucnnn.qa.reboot-eec77ea8.plist').unlink(missing_ok=True)
            config_path.unlink(missing_ok=True)
            Path(__file__).unlink(missing_ok=True)
            return
        except (OSError,ValueError,RuntimeError,AssertionError): time.sleep(4)
    raise SystemExit('post-reboot receipt unavailable')


def approval(work):
    report={}
    link='x-apple.systempreferences:com.apple.LoginItems-Settings.extension?extensionPointIdentifier=com.apple.system_extension.network_extension.extension-point'
    open_settings=run(['open',link]); report['settings_open_exit']=open_settings.returncode
    ui=work/'approval-ui'; a=run(['xcrun','swiftc',HARNESS/'approval-ui.swift','-o',ui],timeout=75)
    report['approval_probe_compile_exit']=a.returncode
    if a.returncode: return report
    q=run([ui],timeout=40)
    report['approval_probe_exit']=q.returncode
    try:
        out=json.loads(q.stdout)
        report.update({k:v for k,v in out.items() if type(v) is bool})
    except ValueError: return report
    if not report.get('uc001_press_requested') or report.get('uc001_switch_after_press'): return report
    local=work/'admin-ui'; a=run(['xcrun','swiftc',HARNESS/'disposable-admin-ui.swift','-o',local],timeout=75)
    report['admin_probe_compile_exit']=a.returncode
    if a.returncode: return report
    name='uc001qa'+secrets.token_hex(4); pw=secrets.token_hex(24)
    secret_file=work/'local-admin-password'; secret_file.write_text(pw);secret_file.chmod(0o600)
    try:
        add=run(['sudo','-n','/usr/sbin/sysadminctl','-addUser',name,'-fullName','UC001 isolated QA','-admin','-password',pw],timeout=25)
        id_result=run(['id','-Gn',name]); report['temporary_admin_created']=id_result.returncode==0 and b'admin' in id_result.stdout.split()
        if report['temporary_admin_created']:
            answer=run([local],extra={'UC001_QA_LOCAL_USER':name,'UC001_QA_LOCAL_SECRET':str(secret_file)},timeout=25)
            report['normal_auth_exit']=answer.returncode
            for v in ('verified_system_extensions_password_dialog=true','submitted_disposable_local_admin_once=true'):
                report[v.split('=')[0]]=v in raw(answer)
            for _ in range(9):
                if any(row.endswith('[activated enabled]') for row in machine_snapshot()['rows']):
                    break
                time.sleep(2)
    finally:
        secret_file.unlink(missing_ok=True)
        if run(['id',name]).returncode==0:
            run(['sudo','-n','/usr/sbin/sysadminctl','-deleteUser',name],timeout=25)
        report['temporary_admin_removed']=run(['id',name]).returncode!=0
    return report


def dmg_tools(home):
    directory=home/'qa-tools'
    directory.mkdir()
    tool=directory/'hdiutil'
    tool.write_text('''#!/bin/sh
if [ "$#" -eq 8 ] && [ "$1" = create ] && [ "$2" = -format ] && [ "$3" = UDZO ] &&
   [ "$4" = -volname ] && [ "$5" = UC001 ] && [ "$6" = -srcfolder ]; then
    echo 'qa_native_dmg_image_capacity=512m' >&2
    shift
    exec /usr/bin/hdiutil create -size 512m "$@"
fi
exec /usr/bin/hdiutil "$@"
''')
    tool.chmod(0o700)
    return {'PATH':str(directory)+os.pathsep+os.environ['PATH']}


def keychain_receipt():
    identity=run(['/usr/bin/security','find-identity','-v','-p','codesigning'])
    domains={}
    for domain in ('user','system','common','dynamic'):
        listing=run(['/usr/bin/security','list-keychains','-d',domain])
        records=[]
        for path in re.findall(r'"([^"\n]+)"',raw(listing)):
            found=run(['/usr/bin/security','find-identity','-v','-p','codesigning',path])
            output=raw(found)
            records.append({'keychain':Path(path).name,'identity_exit':found.returncode,
                            'developer_id_application_count':len(re.findall(r'"Developer ID Application:',output)),
                            'valid_count_text':next((l.strip() for l in output.splitlines() if 'valid identities found' in l),'')})
        domains[domain]={'list_exit':listing.returncode,'paths':records}
    aliases=list(dict.fromkeys(x for x in (os.environ.get('UCONE_MAC_NOTARY_PROFILE'),'uc001-notary','UC001-Developer-ID') if x))
    tests=[]
    for alias in aliases:
        result=run(['/usr/bin/xcrun','notarytool','history','--keychain-profile',alias,'--output-format','json'],timeout=18)
        output=raw(result)
        tests.append({'profile':alias if alias in ('uc001-notary','UC001-Developer-ID') else 'configured profile',
                      'exit':result.returncode,'diagnostic':output.splitlines()[0] if result.returncode and output else ''})
    enrollment=run(['/usr/bin/profiles','status','-type','enrollment'],timeout=12)
    return {'identity_exit':identity.returncode,'developer_id_application_count':len(re.findall(r'"Developer ID Application:',raw(identity))),
            'keychain_domains':domains,'notary_history':tests,'native_mdm_enrollment':raw(enrollment)[-1100:],
            'system_integrity_status':raw(run(['/usr/bin/csrutil','status']))[-650:]}


def stage_unsigned(home, root, qa_dmg, build_env, relay, key):
    folder=home/'unsigned-image-source'; folder.mkdir()
    mount=home/'unsigned-source-mount'; mount.mkdir()
    must(['/usr/bin/hdiutil','attach',qa_dmg,'-readonly','-nobrowse','-quiet','-mountpoint',mount])
    try:
        must(['/usr/bin/ditto',mount/'UC001.app',folder/'UC001.app'])
    finally:
        must(['/usr/bin/hdiutil','detach',mount,'-quiet'])
    app=folder/'UC001.app'
    tunnel=app/'Contents/Library/SystemExtensions'/f'{TARGET}.systemextension'
    targets={'host':app,'extension':tunnel}
    template_team='__UCONE_TEAM_ID__'
    team_prefix=f'{template_team}.vip.ucnnn.uc001.macos'
    for target in (tunnel,app):
        must(['/usr/bin/codesign','--remove-signature',target])
        signature_dir=target/'Contents/_CodeSignature'
        if signature_dir.exists(): shutil.rmtree(signature_dir)
    tunnel_info=tunnel/'Contents/Info.plist'
    properties=plistlib.loads(tunnel_info.read_bytes())
    properties['NetworkExtension']['NEMachServiceName']=team_prefix+'.tunnel'
    tunnel_info.write_bytes(plistlib.dumps(properties,sort_keys=True))
    (folder/'Applications').symlink_to('/Applications')
    helpers=runpy.run_path(str(root/'scripts/build-macos.py'))
    entitlements={}
    for name, label in (('host','app'),('extension','tunnel')):
        path=helpers['release_entitlements'](label,template_team,home)
        entitlements[name]=plistlib.loads(path.read_bytes())
    assert entitlements['host']['com.apple.developer.system-extension.install'] is True
    group='com.apple.security.application-groups'; team_id='com.apple.developer.team-identifier'
    network='com.apple.developer.networking.networkextension'
    for values in entitlements.values():
        assert values[group]==[team_prefix] and values[team_id]==template_team
        assert values[network]==['packet-tunnel-provider-systemextension']
    checks={}
    def code_is_unsigned(path):
        result=run(['/usr/bin/codesign','--display','--verbose=4',path])
        diagnosis=raw(result)
        assert result.returncode!=0 and 'not signed at all' in diagnosis, diagnosis[-2000:]
        return result.returncode
    for name,bundle in targets.items():
        info=plistlib.loads((bundle/'Contents/Info.plist').read_bytes())
        assert info['CFBundleShortVersionString']=='0.1.0'
        assert info['CFBundleIdentifier']==('vip.ucnnn.uc001.macos' if name=='host' else TARGET)
        assert not (bundle/'Contents/embedded.provisionprofile').exists()
        binary=bundle/'Contents/MacOS'/info['CFBundleExecutable']
        must(['xcrun','lipo','-verify_arch','arm64','x86_64',binary])
        checks[name]={'bundle':info['CFBundleIdentifier'],'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
                      'architectures':['arm64','x86_64'],'codesign_display_exit':code_is_unsigned(bundle),
                      'version':info['CFBundleShortVersionString'],'has_profile':False}
    dmg=home/'uc001-0.1.0-unsigned.dmg'
    must(['hdiutil','create','-format','UDZO','-volname','UC001','-srcfolder',folder,dmg],extra=build_env,timeout=240)
    must(['/usr/bin/hdiutil','verify',dmg],timeout=150)
    dmg_unsigned=code_is_unsigned(dmg)
    must(['/usr/bin/hdiutil','attach',dmg,'-readonly','-nobrowse','-quiet','-mountpoint',mount])
    try:
        assert os.readlink(mount/'Applications')=='/Applications'
        mounted_app=mount/'UC001.app'
        mounted_tunnel=mounted_app/'Contents/Library/SystemExtensions'/f'{TARGET}.systemextension'
        for name,bundle in (('host',mounted_app),('extension',mounted_tunnel)):
            info=plistlib.loads((bundle/'Contents/Info.plist').read_bytes())
            binary=bundle/'Contents/MacOS'/info['CFBundleExecutable']
            assert hashlib.sha256(binary.read_bytes()).hexdigest()==checks[name]['binary_sha256']
            code_is_unsigned(bundle)
        assert plistlib.loads((mounted_tunnel/'Contents/Info.plist').read_bytes())['NetworkExtension']['NEMachServiceName']==team_prefix+'.tunnel'
        payload={str(path.relative_to(mounted_app)):hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(mounted_app.rglob('*')) if path.is_file()}
    finally:
        must(['/usr/bin/hdiutil','detach',mount,'-quiet'])
    with dmg.open('rb') as f: checksum=hashlib.file_digest(f,'sha256').hexdigest()
    upload(relay,key,'unsigned-image',filename=dmg.name,size=dmg.stat().st_size,sha256=checksum,
           codified_layout=True,applications_link=True,team_id='unbound',team_template=template_team,
           mach_service_name=team_prefix+'.tunnel',entitlements=entitlements,checks=checks,
           payload_sha256=payload,outer_codesign_display_exit=dmg_unsigned,notarized=False,publishable=False)
    with dmg.open('rb') as f:
        offset=0
        for chunk in iter(lambda:f.read(4<<20),b''):
            headers={'Content-Type':'application/octet-stream','X-QA-Offset':str(offset),
                     'X-QA-Chunk-SHA256':hashlib.sha256(chunk).hexdigest()}
            for attempt in range(7):
                try:
                    with request(relay+'/qa/private-image',key,chunk,headers,timeout=40) as response:
                        if response.status!=204: raise RuntimeError('unsigned image transfer acknowledgement failed')
                    break
                except (OSError,RuntimeError):
                    if attempt==6: raise
                    time.sleep(min(2**attempt,9))
            offset+=len(chunk)
        assert offset==dmg.stat().st_size


def request_activation(exe, home):
    trace=home/'activation-events.log'
    with trace.open('wb') as output:
        request_process=subprocess.Popen([str(exe)],stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.STDOUT)
        try:
            for _ in range(28):
                if trace.stat().st_size or request_process.poll() is not None: break
                time.sleep(1)
            offered=trace.read_text(errors='replace')
            before=machine_snapshot()
            approval_result={}
            if '"user-approval"' in offered and request_process.poll() is None:
                approval_result=approval(home)
            try:
                request_process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                request_process.terminate()
                request_process.wait(timeout=5)
        finally:
            if request_process.poll() is None:
                request_process.kill(); request_process.wait(timeout=5)
    return request_process.returncode,trace.read_text(errors='replace'),before,approval_result


def native_test():
    relay=private_url(); data,key=source_input(relay)
    try:
        home=Path(tempfile.mkdtemp(prefix='uc001-native-',dir=os.environ['RUNNER_TEMP']))
        checkout=home/'source'; count=unpack(data,checkout)
        app_src=checkout/'vpn_app'; before=machine_snapshot()
        os_version=must(['sw_vers','-productVersion']).decode().strip(); arch=must(['uname','-m']).decode().strip()
        toolchains=select_xcode(home)
        upload(relay,key,'runner',macos=os_version,arch=arch,boot=before,exact_source_files=count,xcode=toolchains)
        if not os_version.startswith('15.') or arch!='arm64': raise RuntimeError(f'runner different from requested 15.x/arm64: {os_version}/{arch}')
        if before['app_exists'] or before['rows']: raise RuntimeError('runner not clean')
        upload(relay,key,'keychain-inventory',**keychain_receipt())
        original=(app_src/'macos/app/TunnelConnection.swift').read_text()
        instrumented=original.replace('private func authorizeExtension()', 'func authorizeExtension()').replace(
            'nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}',
            'nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) { emitUC001QAReceipt(["event": "user-approval"]) }')
        assert instrumented!=original and instrumented.count('emitUC001QAReceipt(["event": "user-approval"])')==1
        verified_controller=home/'TunnelConnection.swift'; verified_controller.write_text(instrumented)
        probe=home/'native-approval';must(['xcrun','swiftc','-swift-version','5',HARNESS/'native-approval.swift',verified_controller,'-o',probe],timeout=90)
        pack=home/'native-dmg'
        build_env=dmg_tools(home)
        result=run([sys.executable,app_src/'scripts/build-macos.py','--output',pack],cwd=app_src,extra=build_env,timeout=1350)
        if result.returncode and re.search(r'HTTP Error (429|50[0234])',raw(result)):
            pack=home/'native-dmg-retry'
            result=run([sys.executable,app_src/'scripts/build-macos.py','--output',pack],cwd=app_src,extra=build_env,timeout=1350)
        if result.returncode:
            upload(relay,key,'build',exit=result.returncode,output=raw(result)[-18000:])
            raise RuntimeError('native DMG builder failed')
        manifest=json.loads((pack/'macos-build.json').read_text()); dmg=pack/manifest['package']
        assert manifest['source']==COMMIT and manifest['signing']=='ad hoc' and not manifest['notarized']
        with dmg.open('rb') as f: checksum=hashlib.file_digest(f,'sha256').hexdigest()
        assert checksum==manifest['sha256']
        image_check=run(['/usr/bin/hdiutil','verify',dmg],timeout=120)
        upload(relay,key,'build',exit=0,manifest=manifest,image_verify_exit=image_check.returncode,
               image_verify_output=raw(image_check)[-1500:],explicit_image_capacity='qa_native_dmg_image_capacity=512m' in raw(result))
        if image_check.returncode: raise RuntimeError('native DMG verification failed')
        stage_unsigned(home,app_src,dmg,build_env,relay,key)
        mount=home/'mount';mount.mkdir()
        must(['hdiutil','attach',dmg,'-readonly','-nobrowse','-quiet','-mountpoint',mount])
        try:
            must(['sudo','-n','ditto',mount/'UC001.app',APP])
        finally:
            run(['hdiutil','detach',mount,'-quiet'])
        exe=APP/'Contents/MacOS/UC001'
        sysext=APP/'Contents/Library/SystemExtensions'/f'{TARGET}.systemextension'
        must(['codesign','--verify','--deep','--strict',APP])
        ent_code='import pathlib,runpy,sys; m=runpy.run_path(sys.argv[1]); [m["release_entitlements"](kind,"ADHOC",pathlib.Path(sys.argv[2])) for kind in ("app","tunnel")]'
        must([sys.executable,'-c',ent_code,app_src/'scripts/build-macos.py',home])
        must(['sudo','-n','install','-m','0755',probe,exe])
        for target,entitlements in ((sysext,home/'tunnel-release-entitlements.plist'),(APP,home/'app-release-entitlements.plist')):
            must(['sudo','-n','codesign','--force','--sign','-','--entitlements',entitlements,target])
        must(['codesign','--verify','--deep','--strict',APP])
        activate,observed,status,approved=request_activation(exe,home)
        after=machine_snapshot()
        upload(relay,key,'reboot-setup',test_harness_signature='ad hoc, only for establishing an existing registration on this VM',
               activation_exit=activate,activation_output=observed[-1500:],after_activation=status,
               approval=approved,after_approval=after)
        if not any(row.endswith('[activated enabled]') for row in after['rows']):
            raise RuntimeError('The new test VM had no enabled UC001 registration to remove before the reboot')
        if after['rows']:
            attempt_remove=run([exe,'deactivate'],timeout=24)
            removal={'exit':attempt_remove.returncode,'output':raw(attempt_remove)[-1400:]}
        else:
            removal={'attempted':False}
        syslog=run(['/usr/bin/log','show','--last','4m','--style','compact','--predicate',
            '(process == "sysextd" OR process == "nesessionmanager") AND eventMessage CONTAINS[c] "vip.ucnnn.uc001.macos"'],timeout=8)
        remove_script='import shutil,sys; assert sys.argv[1]=="/Applications/UC001.app"; shutil.rmtree(sys.argv[1])'
        must(['sudo','-n',sys.executable,'-c',remove_script,APP]); assert not APP.exists()
        final_before=machine_snapshot()
        daemon=Path('/Library/LaunchDaemons/vip.ucnnn.qa.reboot-eec77ea8.plist')
        persistent=Path('/private/var/tmp/uc001-qa-eec77ea8')
        must(['sudo','-n','install','-d','-m','0700',persistent]); must(['sudo','-n','install','-m','0700',__file__,persistent/'report.py'])
        manifest_file=home/'reboot.json'
        manifest_file.write_text(json.dumps({'before':final_before,'relay':relay,'receipt':key,'registration_count':len(after['rows'])}));manifest_file.chmod(0o600)
        must(['sudo','-n','install','-m','0600',manifest_file,persistent/'reboot.json']);manifest_file.unlink()
        local_plist=home/'launch.plist'
        local_plist.write_bytes(plistlib.dumps({'Label':'vip.ucnnn.qa.reboot-eec77ea8','ProgramArguments':[sys.executable,str(persistent/'report.py'),'after-reboot',str(persistent/'reboot.json')], 'RunAtLoad':True}))
        must(['/usr/bin/plutil','-lint',local_plist]);must(['sudo','-n','install','-m','0644',local_plist,daemon])
        must(['sudo','-n','/bin/launchctl','bootstrap','system',daemon])
        for _ in range(35):
            if run(['sudo','-n','/bin/test','-f',persistent/'ready'],timeout=5).returncode==0:
                break
            time.sleep(1)
        else:
            raise RuntimeError('The root startup reporter could not prove local execution and receipt delivery')
        shutdown_log=home/'shutdown.log'
        with shutdown_log.open('wb') as stream:
            child=subprocess.Popen(['sudo','-n','/sbin/shutdown','-r','+1','UC001 disposable runner reboot QA'],
                stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                child.wait(timeout=6)
            except subprocess.TimeoutExpired:
                pass
        shutdown_output=shutdown_log.read_text(errors='replace')[-1500:]
        scheduled=child.returncode==0 or (child.returncode is None and bool(re.search(r'shutdown|reboot',shutdown_output,re.I)))
        upload(relay,key,'reboot-requested',before=final_before,shutdown_exit=child.returncode,shutdown_output=shutdown_output,
               shutdown_scheduled=scheduled,reporter_installed=True,registration_count=len(after['rows']),
               deactivation=removal,apple_log=raw(syslog)[-7600:])
        if not scheduled: raise RuntimeError('runner declined reboot request')
        deadline=time.monotonic()+44*60
        while time.monotonic()<deadline:
            time.sleep(15)
        raise RuntimeError('Runner did not complete the scheduled restart within the observation window')
    except Exception as error:
        try: upload(relay,key,'failure',error_type=type(error).__name__,detail=str(error)[-3000:])
        finally: print('native QA did not complete; private server receipt carries diagnostic',flush=True)
        raise SystemExit(1) from None


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='after-reboot': post_boot(sys.argv[2])
    else: native_test()
