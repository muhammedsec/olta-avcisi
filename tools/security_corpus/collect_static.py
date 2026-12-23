"""Bounded static MalwareBazaar collection; never import or run specimen code."""
import ast
import datetime
import hashlib
import hmac
import io
import json
import pathlib
import struct
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent
LIMIT = 10 * 1024 * 1024
API = 'https://mb-api.abuse.ch/api/v1/'
KEY_FILE = pathlib.Path(r'C:\Users\pentester\AppData\Local\Temp\opencode\mb_test.py')
PROOFPOINT = 'https://www.proofpoint.com/us/blog/threat-insight/unpacking-cruciferra-analysis-sophisticated-crypter-service'
STRELA = 'https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2025-02-10-IOCs-for-StrelaStealer-activity.txt'
TARGETS = [
    dict(id='2026-ta4922-tax', sha256='3c181f642e24c28602a87be7f195e2f3d1ffa30b37e20f5121d99f88b22ab80e',
         campaign_date='2026-04-28', campaign_date_basis='Proofpoint IOC first-seen; campaign period late April–early June 2026',
         report_date='2026-07-20', report_url=PROOFPOINT, report_supplier='Proofpoint',
         report_label='TA4922 Cruciferra / AsyncRAT', original_name='Tax-Number52563.zip',
         role='initial_delivery_container_after_email_link',
         chain='Email body or PDF URL -> fake tax portal -> ZIP -> executable/DLL pair -> Cruciferra -> reported AsyncRAT',
         provenance_note='Report hash matches the repository object. Repository calls it StormKitty and names an IMG ZIP. Preserve conflict; do not resolve family from reputation alone.'),
    dict(id='2026-guest-complaint', sha256='3f31aee0948d16f8d64bf6bec69a4331099993e502b11bfc56b2c0112024489d',
         campaign_date='2026-06-29', campaign_date_basis='Proofpoint IOC first-seen; guest-complaint campaign late June 2026',
         report_date='2026-07-20', report_url=PROOFPOINT, report_supplier='Proofpoint',
         report_label='Cruciferra / zgRAT', original_name='photo295825092412.zip',
         role='initial_delivery_container_after_email_link',
         chain='Guest-complaint email URL -> ZIP/LNK -> PowerShell -> additional ZIP -> Cruciferra -> reported zgRAT',
         provenance_note='IOC table calls this a payload ZIP; chain description places a zipped LNK before the subsequent loader ZIP. Archive member metadata is recorded for role review.'),
    dict(id='2025-strelastealer-webdav', sha256='f3677f29dee7338da89321564757caa15ce0c50f85540977b7470bf3a6ca0d2c',
         campaign_date='2025-01-23', campaign_date_basis='Unit42 DLL first-seen date; campaign analysis 2025-02-10',
         report_date='2025-02-10', report_url=STRELA, report_supplier='Palo Alto Networks Unit 42',
         report_label='StrelaStealer', original_name=None,
         role='final_payload_not_email_attachment',
         chain='Email ZIP -> locale-gated JavaScript -> decoy PDF plus remote WebDAV DLL execution',
         provenance_note='Final DLL only: initial ZIP and JS hashes tried were absent from MalwareBazaar. This specimen cannot stand in for a complete EML or first-stage attachment test.'),
]


def load_key():
    tree = ast.parse(KEY_FILE.read_text(encoding='utf-8-sig'))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'KEY' for t in node.targets):
            value = ast.literal_eval(node.value)
            if isinstance(value, str) and value:
                return value
    raise ValueError('Expected a literal KEY assignment in existing credential file')


def request(key, values):
    req = urllib.request.Request(API, data=urllib.parse.urlencode(values).encode(), headers={'Auth-Key': key})
    with urllib.request.urlopen(req, timeout=35) as response:
        length = response.headers.get('Content-Length')
        if length and int(length) > LIMIT:
            raise ValueError('Repository response exceeds 10 MiB')
        body = response.read(LIMIT + 1)
        if len(body) > LIMIT:
            raise ValueError('Repository response exceeds 10 MiB')
        return body


def inflate(data, method):
    if method == 0:
        result = data
    elif method == 8:
        dec = zlib.decompressobj(-15)
        result = dec.decompress(data, LIMIT + 1)
        if len(result) > LIMIT or not dec.eof or dec.unconsumed_tail:
            raise ValueError('Invalid or over-limit deflate stream')
    else:
        raise ValueError('Unsupported ZIP compression')
    if len(result) > LIMIT:
        raise ValueError('Uncompressed member exceeds 10 MiB')
    return result


def read_member(blob, archive, info):
    if info.file_size > LIMIT or info.compress_size > LIMIT:
        raise ValueError('Member exceeds 10 MiB')
    if info.compress_type != 99:
        return archive.read(info, pwd=b'infected')
    # WinZip AES: verify password and authentication before bounded decompression.
    from Cryptodome.Cipher import AES
    from Cryptodome.Util import Counter
    extra = info.extra
    aes = None
    while len(extra) >= 4:
        kind, size = struct.unpack_from('<HH', extra)
        value, extra = extra[4:4 + size], extra[4 + size:]
        if kind == 0x9901:
            aes = value
    if not aes or len(aes) != 7:
        raise ValueError('Missing AES metadata')
    version, vendor, strength, method = struct.unpack('<H2sBH', aes)
    if vendor != b'AE' or version not in (1, 2) or strength not in (1, 2, 3):
        raise ValueError('Unsupported AES metadata')
    keylen, saltlen = {1: (16, 8), 2: (24, 12), 3: (32, 16)}[strength]
    offset = info.header_offset
    if blob[offset:offset + 4] != b'PK\x03\x04':
        raise ValueError('Invalid local ZIP header')
    namelen, extralen = struct.unpack_from('<HH', blob, offset + 26)
    start = offset + 30 + namelen + extralen
    packed = blob[start:start + info.compress_size]
    if len(packed) < saltlen + 12:
        raise ValueError('Truncated AES member')
    salt, verifier = packed[:saltlen], packed[saltlen:saltlen + 2]
    encrypted, mac = packed[saltlen + 2:-10], packed[-10:]
    keys = hashlib.pbkdf2_hmac('sha1', b'infected', salt, 1000, 2 * keylen + 2)
    if not hmac.compare_digest(keys[-2:], verifier):
        raise ValueError('Repository password verification failed')
    if not hmac.compare_digest(hmac.new(keys[keylen:2 * keylen], encrypted, 'sha1').digest()[:10], mac):
        raise ValueError('Repository AES authentication failed')
    clear = AES.new(keys[:keylen], AES.MODE_CTR, counter=Counter.new(128, initial_value=1, little_endian=True)).decrypt(encrypted)
    return inflate(clear, method)


def archive_inventory(blob):
    if not zipfile.is_zipfile(io.BytesIO(blob)):
        return None
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        return [dict(name=i.filename, size=i.file_size, compressed_size=i.compress_size,
                     encrypted=bool(i.flag_bits & 1), compression=i.compress_type,
                     modified_time=list(i.date_time)) for i in archive.infolist()[:100]]


def main():
    manifest_path = ROOT / 'manifest.json'
    if manifest_path.exists():
        raise SystemExit('Manifest already exists; inspect existing results instead of repeating collection')
    key = load_key()
    output = dict(schema_version=1, researched_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  scope='Static research only; no detector runs; no malware execution; no user-file upload',
                  limits=dict(max_new_specimens=3, max_download_bytes=LIMIT, max_specimen_bytes=LIMIT),
                  distinct_reported_campaign_chains=3, independent_report_sources=2,
                  campaign_independence_note='Distinct chains; two 2026 chains share Cruciferra service context. Operational independence is not established.',
                  detector_tests_status='not_run_parent_owned',
                  samples=[], acquisition_attempts=[])
    sample_dir = ROOT / 'samples'
    sample_dir.mkdir(parents=True, exist_ok=True)
    for target in TARGETS:
        record = dict(target, status='not_collected', detector_test_status='not_run')
        try:
            meta = json.loads(request(key, dict(query='get_info', hash=target['sha256'])))
            if meta.get('query_status') != 'ok':
                record['blocker'] = dict(query_status=meta.get('query_status'))
                continue
            item = next(x for x in meta['data'] if x['sha256_hash'] == target['sha256'])
            fields = ['sha256_hash', 'sha1_hash', 'file_size', 'file_type', 'file_name', 'signature', 'first_seen', 'last_seen', 'reporter', 'tags']
            record['repository'] = dict(supplier='abuse.ch MalwareBazaar', api=API,
                                       detail_url='https://bazaar.abuse.ch/sample/' + target['sha256'] + '/',
                                       metadata={k: item.get(k) for k in fields})
            if int(item['file_size']) > LIMIT:
                raise ValueError('Repository specimen exceeds 10 MiB')
            wrapper = request(key, dict(query='get_file', sha256_hash=target['sha256']))
            if not zipfile.is_zipfile(io.BytesIO(wrapper)):
                try:
                    record['blocker'] = dict(query_status=json.loads(wrapper).get('query_status'))
                except (ValueError, UnicodeDecodeError):
                    record['blocker'] = dict(reason='API did not return a ZIP')
                continue
            record['repository_wrapper_sha256'] = hashlib.sha256(wrapper).hexdigest()
            with zipfile.ZipFile(io.BytesIO(wrapper)) as archive:
                members = [i for i in archive.infolist() if not i.is_dir()]
                if len(members) != 1:
                    raise ValueError('Expected exactly one repository specimen member')
                info = members[0]
                clear = read_member(wrapper, archive, info)
                if len(clear) > LIMIT or len(clear) != info.file_size:
                    raise ValueError('Invalid or over-limit specimen length')
                if hashlib.sha256(clear).hexdigest() != target['sha256']:
                    raise ValueError('Extracted specimen SHA256 mismatch')
                if len(clear) != int(item['file_size']):
                    raise ValueError('Repository metadata size mismatch')
                dest = sample_dir / (target['sha256'] + '.bin')
                with dest.open('xb') as f:
                    f.write(clear)
                record.update(status='collected_hash_verified', path='samples/' + dest.name,
                              bytes=len(clear), sha256_verified=True,
                              wrapper_member_name=info.filename, wrapper_encrypted=bool(info.flag_bits & 1),
                              wrapper_compression=info.compress_type,
                              static_inventory=archive_inventory(clear))
        except urllib.error.HTTPError as exc:
            record['blocker'] = dict(type='HTTPError', http_status=exc.code)
        except Exception as exc:
            # Exception messages from request/credential libraries are deliberately not logged.
            record['blocker'] = dict(type=type(exc).__name__, reason='Collection or static verification failed; no execution attempted')
        finally:
            output['samples'].append(record)
            manifest_path.write_text(json.dumps(output, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            print(json.dumps(dict(id=record['id'], status=record['status'], bytes=record.get('bytes'), blocker=record.get('blocker'))))


if __name__ == '__main__':
    main()
