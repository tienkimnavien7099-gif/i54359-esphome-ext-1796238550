import os, sys, re, hashlib, json, pathlib, fnmatch, socket
NONCE="I54658_CONFIG_ENV_SCAN_V1"
MAX_FILE=256*1024
MAX_ENV=256*1024
ALLOWED_EXT={'.yaml','.yml','.json','.toml','.env','.txt','.conf'}
EXCLUDE_DIRS={'.git','.esphome','__pycache__'}
# Known AI provider/API token patterns. Order more-specific first.
PATS=[
 ('anthropic', re.compile(r'sk-ant-(?:api|admin)[0-9A-Za-z_\-]{20,}')),
 ('openrouter', re.compile(r'sk-or-v1-[0-9A-Za-z_\-]{20,}')),
 ('openai_project', re.compile(r'sk-proj-[0-9A-Za-z_\-]{20,}')),
 ('openai_service', re.compile(r'sk-svcacct-[0-9A-Za-z_\-]{20,}')),
 ('openai_admin', re.compile(r'sk-admin-[0-9A-Za-z_\-]{20,}')),
 ('google_gemini', re.compile(r'AIza[0-9A-Za-z_\-]{30,}')),
 ('groq', re.compile(r'gsk_[0-9A-Za-z]{20,}')),
 ('xai', re.compile(r'xai-[0-9A-Za-z_\-]{20,}')),
 ('huggingface', re.compile(r'hf_[0-9A-Za-z]{20,}')),
 ('replicate', re.compile(r'r8_[0-9A-Za-z]{20,}')),
 ('perplexity', re.compile(r'pplx-[0-9A-Za-z_\-]{20,}')),
 ('pinecone', re.compile(r'pcsk_[0-9A-Za-z_\-]{20,}')),
 ('fireworks', re.compile(r'fw_[0-9A-Za-z_\-]{20,}')),
 ('cerebras', re.compile(r'csk-[0-9A-Za-z_\-]{20,}')),
 ('langsmith', re.compile(r'ls__[0-9A-Za-z_\-]{20,}')),
 ('deepgram', re.compile(r'dg_[0-9A-Za-z_\-]{20,}')),
 ('e2b', re.compile(r'e2b_[0-9A-Za-z_\-]{20,}')),
 ('together', re.compile(r'(?:together_|tgp_v1_)[0-9A-Za-z_\-]{20,}')),
]
# Only raise UNKNOWN in credential-looking context and exclude ordinary IoT/WiFi/OTA/API encryption context.
UNKNOWN_RE=re.compile(r'(?i)(?:api[_-]?key|token|secret|bearer|auth|credential|password|private[_-]?key)\s*[=:]\s*["\']?([A-Za-z0-9_\-./+=]{20,})')
EXCLUDE_CTX=re.compile(r'(?i)(wifi|ssid|ota|encryption[_ -]?key|api\s+encryption|psk|mac|bssid|bluetooth|ble|mqtt_password_placeholder)')
PLACEHOLDER=re.compile(r'(?i)(changeme|example|sample|placeholder|dummy|test|your[_-]?key|xxxx|none|null|false|true)')

def mask(v):
    v=str(v)
    if len(v)<=8: return '<redacted:%d>'%len(v)
    return v[:4]+'...'+v[-4:]+'(len=%d)'%len(v)

def hash_ctx(s):
    return hashlib.sha256((s or '').encode('utf-8','replace')).hexdigest()[:16]

def clean_line(s):
    # redact common assignment values from context while preserving key names.
    s=(s or '').replace('\x00',' ')
    s=re.sub(r'(?i)(password|secret|token|api[_-]?key|key|auth|credential)(\s*[=:]\s*)([^\s,;}#]+)', lambda m: m.group(1)+m.group(2)+mask(m.group(3).strip('"\'')), s)
    if len(s)>220: s=s[:220]+'...[truncated]'
    return s

def classify_line(line):
    hits=[]
    for provider,pat in PATS:
        for m in pat.finditer(line or ''):
            val=m.group(0)
            if PLACEHOLDER.search(val): continue
            hits.append({'provider':provider,'masked':mask(val),'kind':'known','span':m.span()})
    if not hits and not EXCLUDE_CTX.search(line or ''):
        for m in UNKNOWN_RE.finditer(line or ''):
            val=m.group(1).strip('"\'')
            if PLACEHOLDER.search(val): continue
            # avoid generic paths/URLs without API-key-like context.
            if val.startswith(('http://','https://','/')): continue
            hits.append({'provider':'UNKNOWN_TOKEN','masked':mask(val),'kind':'unknown','span':m.span(1)})
    return hits

def parse_env(path):
    out={'path':path,'ok':False,'env_count':0,'env_names_lengths':[],'hits':[],'error':None}
    try:
        raw=open(path,'rb').read(MAX_ENV+1)
        if len(raw)>MAX_ENV:
            raw=raw[:MAX_ENV]
            out['truncated']=True
        pairs=raw.split(b'\x00')
        for idx,p in enumerate(pairs):
            if not p: continue
            s=p.decode('utf-8','replace')
            if '=' in s:
                k,v=s.split('=',1)
            else:
                k,v=s,''
            out['env_count']+=1
            out['env_names_lengths'].append({'name':k[:80],'value_len':len(v)})
            line=f'{k}={v}'
            for h in classify_line(line):
                out['hits'].append({'var':k[:80],'provider':h['provider'],'masked_value':h['masked'],'context_hash':hash_ctx(k+'='+v[:64]),'context':clean_line(k+'='+v)})
        out['ok']=True
    except Exception as e:
        out['error']=type(e).__name__+': '+str(e)
    return out

def iter_config():
    root=pathlib.Path('/config')
    try:
        for p in root.rglob('*'):
            try:
                rel=p.relative_to(root)
                if any(part in EXCLUDE_DIRS for part in rel.parts):
                    continue
                if not p.is_file(): continue
                if p.suffix.lower() not in ALLOWED_EXT and p.name not in ('.env',): continue
                st=p.stat()
                if st.st_size>MAX_FILE: continue
                yield p, st.st_size
            except Exception:
                continue
    except Exception as e:
        yield ('ERROR:'+type(e).__name__+': '+str(e), -1)

def scan_file(p):
    res={'path':str(p),'size':None,'lines':0,'hits':[],'error':None}
    try:
        b=open(p,'rb').read(MAX_FILE+1)
        res['size']=len(b)
        # small binary guard
        if b'\x00' in b[:4096]:
            res['error']='binary_skipped'
            return res
        text=b.decode('utf-8','replace')
        lines=text.splitlines()
        res['lines']=len(lines)
        for i,line in enumerate(lines,1):
            hs=classify_line(line)
            if not hs: continue
            prev=lines[i-2] if i>=2 else ''
            nxt=lines[i] if i < len(lines) else ''
            for h in hs:
                res['hits'].append({'line_no':i,'provider':h['provider'],'masked_value':h['masked'],'context_hash':hash_ctx(prev+'\n'+line+'\n'+nxt),'context_before':clean_line(prev),'context_line':clean_line(line),'context_after':clean_line(nxt)})
    except Exception as e:
        res['error']=type(e).__name__+': '+str(e)
    return res

def main():
    envs=[parse_env('/proc/self/environ'), parse_env('/proc/1/environ')]
    files=[]; hits=[]; total_bytes=0; skipped=[]
    for p,size in iter_config():
        if isinstance(p,str) and p.startswith('ERROR:'):
            skipped.append(p); continue
        r=scan_file(p); files.append({'path':r['path'],'size':r['size'],'lines':r['lines'],'error':r['error'],'hits_count':len(r['hits'])})
        total_bytes += r['size'] or 0
        for h in r['hits']:
            hh={'path':r['path'], **h}
            hits.append(hh)
    summary={
      'nonce':NONCE,
      'host':socket.gethostname(),
      'cwd':os.getcwd(),
      'uid':os.getuid(),
      'env_sources':[{'path':e['path'],'ok':e['ok'],'env_count':e['env_count'],'error':e['error'],'hits_count':len(e['hits']),'env_names_lengths':e['env_names_lengths']} for e in envs],
      'env_hits':[{'path':e['path'], **h} for e in envs for h in e['hits']],
      'config_scan':{'root':'/config','allowed_ext':sorted(ALLOWED_EXT),'max_file_bytes':MAX_FILE,'files_scanned':len(files),'bytes_scanned':total_bytes,'files':files,'skipped_notes':skipped},
      'file_hits':hits,
      'ai_key_result':'HITS_PRESENT' if (hits or any(e['hits'] for e in envs)) else 'NO_AI_OR_UNKNOWN_TOKEN_HITS',
      'note':'Only variable names/lengths and masked matches are returned; no full environment or full file contents.'
    }
    txt=json.dumps(summary, sort_keys=True, ensure_ascii=False)
    # Keep response bounded.
    if len(txt)>18000:
        compact={k:summary[k] for k in ('nonce','host','cwd','uid','env_sources','env_hits','config_scan','file_hits','ai_key_result','note')}
        # drop per-file list if too long but keep counts/hits
        compact['config_scan']=dict(summary['config_scan'])
        compact['config_scan']['files']=summary['config_scan']['files'][:80]
        txt=json.dumps(compact, sort_keys=True, ensure_ascii=False)
    raise RuntimeError('\n---I54658_SCAN_BEGIN---\n'+txt+'\n---I54658_SCAN_END---')
main()
