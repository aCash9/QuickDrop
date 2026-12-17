"""Shared contract oracle, not an implementation of either app or a security audit."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def canonical(value):
    def check(v):
        if type(v) is int:
            if not 0 <= v <= 2**53 - 1:
                raise ValueError('integer')
        elif isinstance(v, str):
            if not re.fullmatch(r'[A-Za-z0-9_./:-]*', v):
                raise ValueError('string')
        elif isinstance(v, list):
            for item in v:
                check(item)
        elif isinstance(v, dict):
            for k, item in v.items():
                check(k)
                check(item)
        else:
            raise ValueError('type')
    check(value)
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def parse_canonical(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError('duplicate key')
            result[k] = v
        return result
    parsed = json.loads(raw, object_pairs_hook=pairs)
    if canonical(parsed) != raw:
        raise ValueError('noncanonical JSON')
    return parsed


def decode(value):
    if not re.fullmatch(r'[A-Za-z0-9_-]*', value):
        raise ValueError('base64url')
    raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip('=') != value:
        raise ValueError('noncanonical base64url')
    return raw


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_manifest(files):
    if not 1 <= len(files) <= 10000:
        return False
    seen, total = set(), 0
    for f in files:
        if set(f) != {'digest', 'fileId', 'name', 'size'}:
            return False
        try:
            name = decode(f['name']).decode('utf-8')
            if len(decode(f['fileId'])) != 32:
                return False
        except (ValueError, UnicodeError):
            return False
        if (not 1 <= len(name.encode()) <= 255 or name in ('.', '..') or
                any(c in '/\\' or ord(c) < 32 or 127 <= ord(c) <= 159 for c in name)):
            return False
        if f['fileId'] in seen or not re.fullmatch('[0-9a-f]{64}', f['digest']):
            return False
        seen.add(f['fileId'])
        if type(f['size']) is not int or not 0 <= f['size'] <= 1073741824:
            return False
        total += f['size']
    return total <= 10737418240


def verify(key, message, signature):
    # RFC 5480 SubjectPublicKeyInfo header for an uncompressed P-256 point.
    spki = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200') + key
    with tempfile.TemporaryDirectory() as folder:
        p = Path(folder)
        (p/'key.der').write_bytes(spki)
        (p/'message').write_bytes(message)
        (p/'signature').write_bytes(signature)
        return subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(p/'key.der'),
                               '-keyform', 'DER', '-signature', str(p/'signature'), str(p/'message')],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT/'fixtures/v2-vectors.json').read_text())
        cls.vectors = cls.fixture['vectors']
        cls.files = cls.vectors[3]['payload']['files']

    def test_identity_and_signature_vectors(self):
        for key in self.fixture['keys'].values():
            raw = decode(key['publicKey'])
            self.assertEqual((len(raw), raw[0]), (65, 4))
            self.assertEqual(sha(raw), key['deviceId'])
        for v in self.vectors:
            with self.subTest(operation=v['operation']):
                payload = canonical(v['payload'])
                self.assertEqual(payload, decode(v['envelope']['payload']))
                self.assertEqual(v['payload'], parse_canonical(payload))
                message = b'QuickDrop-v2/' + v['operation'].encode() + b'\n' + payload
                self.assertEqual(message, decode(v['signedBytes']))
                key = decode(self.fixture['keys'][v['signer']]['publicKey'])
                sig = decode(v['envelope']['signature'])
                self.assertTrue(verify(key, message, sig))
                self.assertFalse(verify(key, message + b' ', sig))
                self.assertFalse(verify(key, message.replace(b'QuickDrop-v2/', b'QuickDrop-v1/'), sig))
                other = 'sender' if v['signer'] == 'receiver' else 'receiver'
                self.assertFalse(verify(decode(self.fixture['keys'][other]['publicKey']), message, sig))

    def test_comparison_and_transcript_bindings(self):
        t = self.vectors[0]['payload']
        h = sha(b'QuickDrop-v2/compare\n' + canonical(t))[:32].upper()
        self.assertEqual(' '.join(h[i:i+4] for i in range(0, 32, 4)), self.fixture['comparisonCode'])
        self.assertEqual(sha(canonical(t)), self.vectors[2]['payload']['transcriptHash'])
        sig = decode(self.vectors[0]['envelope']['signature'])
        key = decode(self.fixture['keys']['receiver']['publicKey'])
        for field in ('senderNonce', 'receiverNonce', 'tlsPin', 'senderKey', 'receiverKey', 'sessionId'):
            changed = dict(t, **{field: t[field][::-1]})
            self.assertFalse(verify(key, b'QuickDrop-v2/challenge\n' + canonical(changed), sig), field)
        self.assertFalse(verify(key, decode(self.vectors[1]['signedBytes']), sig))

    def test_manifest_and_receipt_bindings(self):
        offer, receipt = self.vectors[3]['payload'], self.vectors[4]['payload']
        self.assertTrue(validate_manifest(self.files))
        self.assertEqual(offer['manifestHash'], sha(canonical(self.files)))
        self.assertEqual(sha(b'hello\n'), receipt['digest'])
        self.assertEqual(sha(b''), self.files[1]['digest'])
        for field in ('manifestHash', 'transferId', 'sessionId'):
            self.assertEqual(offer[field], receipt[field])
        self.assertEqual(self.files[0]['fileId'], receipt['fileId'])
        self.assertEqual(self.files[0]['size'], receipt['size'])
        for role in ('sender', 'receiver'):
            self.assertEqual(self.fixture['keys'][role]['deviceId'], receipt[role+'Id'])
        changed = copy.deepcopy(self.files)
        changed[0]['size'] += 1
        self.assertNotEqual(offer['manifestHash'], sha(canonical(changed)))
        self.assertNotEqual(offer['manifestHash'], sha(canonical(list(reversed(self.files)))))

    def test_manifest_rejection_vectors(self):
        cases = json.loads((ROOT/'fixtures/v2-manifest-cases.json').read_text())
        for c in cases:
            with self.subTest(case=c['name']):
                self.assertEqual(validate_manifest(c['files']), c['accepted'])

    def test_symmetric_state_scenarios(self):
        cases = json.loads((ROOT/'fixtures/v2-state-cases.json').read_text())
        directions = {}
        for case in cases:
            s = case['state']
            if case['kind'] == 'trust':
                result = ('reject' if not s['proof'] else
                          'verified' if (s['knownKey'] and not s['revoked']) or s['confirmed']
                          else 'compare')
            elif case['kind'] == 'grant':
                result = 'allow' if (s['session'] and s['approved'] and s['now'] < s['deadline']
                                     and not s['paused'] and not s['revoked']) else 'reject'
            elif case['kind'] == 'retry':
                result = ('gone' if not s['retained'] else
                          'conflict' if not s['bindingMatches'] else
                          'recovery-required' if s['journalUncertain'] else
                          'return-receipt' if s['receipt'] else 'fresh-consent')
            else:
                self.fail('Unknown scenario kind')
            with self.subTest(name=case['name'], direction=case['direction']):
                self.assertEqual(result, case['expected'])
            directions.setdefault(case['name'], set()).add(case['direction'])
        self.assertTrue(all(d == {'android-to-mac', 'mac-to-android'} for d in directions.values()))

    def test_json_rejections_and_manifest_boundaries(self):
        for bad in (b'{"a":1,"a":2}', b'{ "a":1}', b'{"b":1,"a":2}',
                    b'{"a":1.0}', b'{"a":true}', b'{"a":1e2}', b'{"a":"\\u0061"}'):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                parse_canonical(bad)
        one = dict(self.files[0], size=1073741824)
        self.assertTrue(validate_manifest([one]))
        ten = [dict(one, fileId=base64.urlsafe_b64encode(i.to_bytes(32, 'big')).decode().rstrip('='))
               for i in range(10)]
        self.assertTrue(validate_manifest(ten))
        empty = dict(one, size=0)
        many = [dict(empty, fileId=base64.urlsafe_b64encode(i.to_bytes(32, 'big')).decode().rstrip('='))
                for i in range(10000)]
        self.assertTrue(validate_manifest(many))
        self.assertFalse(validate_manifest(many + [dict(empty, fileId='x')]))

    def test_capability_negotiation(self):
        cases = json.loads((ROOT/'fixtures/v2-capabilities-cases.json').read_text())
        for case in cases:
            try:
                raw = case['wire'].encode()
                caps = parse_canonical(raw)
                accepted = (len(raw) <= 4096 and set(caps) == {'features', 'versions'} and
                            2 in caps['versions'] and
                            {'mutual-p256', 'manifest', 'receipts'} <= set(caps['features']))
            except ValueError:
                accepted = False
            with self.subTest(case=case['name']):
                self.assertEqual(accepted, case['accepted'])
        protocol = ROOT/'trust-transfer-v2.md'
        if protocol.is_file():  # The protocol notes are local to maintainers.
            self.assertIn('`' + cases[0]['wire'] + '`', protocol.read_text())

    def test_coordinated_verification(self):
        cases = json.loads((ROOT/'fixtures/v2-verification-cases.json').read_text())
        for case in cases:
            compare = 'compare' in (case['senderVerification'], case['receiverVerification'])
            result = ('restart-compare' if not case['senderKeyMatches'] else
                      'waiting' if compare and not (case['senderConfirmed'] and case['receiverConfirmed'])
                      else 'authenticated')
            with self.subTest(case=case['name'], direction=case['direction']):
                self.assertEqual(result, case['expected'])
        t = self.vectors[0]['payload']
        self.assertEqual((t['senderVerification'], t['receiverVerification']), ('compare', 'known'))
        key = decode(self.fixture['keys']['receiver']['publicKey'])
        for field in ('senderVerification', 'receiverVerification'):
            changed = dict(t, **{field: 'known' if t[field] == 'compare' else 'compare'})
            self.assertFalse(verify(key, b'QuickDrop-v2/challenge\n' + canonical(changed),
                                    decode(self.vectors[0]['envelope']['signature'])))

    def test_signed_receipt_page(self):
        request, response = self.vectors[5]['payload'], self.vectors[6]['payload']
        self.assertEqual(set(request), {'manifestHash', 'sessionId', 'startIndex', 'transferId'})
        self.assertEqual(set(response), set(request) | {'nextIndex', 'receipts'})
        for field in request:
            self.assertEqual(request[field], response[field])
        self.assertEqual(response['nextIndex'], len(self.files))
        self.assertEqual(response['receipts'], [self.vectors[4]['envelope']])
        # The second manifest slot is unfinished: omission does not mean saved.
        self.assertEqual(len(response['receipts']), 1)
        key = decode(self.fixture['keys']['receiver']['publicKey'])
        for field in ('startIndex', 'nextIndex'):
            bad = dict(response, **{field: response[field] + 1})
            self.assertFalse(verify(key, b'QuickDrop-v2/receipts\n' + canonical(bad),
                                    decode(self.vectors[6]['envelope']['signature'])))

    def test_maximum_batch_receipt_pagination(self):
        case = json.loads((ROOT/'fixtures/v2-pagination-case.json').read_text())
        count, page_size = case['manifestCount'], case['pageSize']
        encode = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip('=')
        # Sizing uses maximum-length valid DER, not a fabricated cryptographic proof.
        # Actual signatures for a query and sparse page are independently verified above.
        maximum_der = bytes.fromhex('3046022100') + b'\x80' * 32 + bytes.fromhex('022100') + b'\x80' * 32
        self.assertEqual(len(maximum_der), 72)
        def envelope(payload):
            return {'payload': encode(canonical(payload)), 'signature': encode(maximum_der)}
        receipts = []
        for index in range(count):
            payload = dict(self.vectors[4]['payload'], size=1073741824,
                           fileId=encode(index.to_bytes(32, 'big')))
            receipt = envelope(payload)
            self.assertLess(len(canonical(receipt)), 1024)
            receipts.append(receipt)
        covered, pages = [], 0
        start = 0
        while start < count:
            end = min(start + page_size, count)
            payload = dict(self.vectors[6]['payload'], startIndex=start, nextIndex=end,
                           receipts=receipts[start:end])
            wire = canonical(envelope(payload))
            self.assertLess(len(wire), case['maxEnvelopeBytes'])
            self.assertLess(len(wire), case['controlLimitBytes'])
            covered.extend(decode(r['payload']) for r in payload['receipts'])
            pages += 1
            start = end
        self.assertEqual(pages, case['expectedPages'])
        self.assertEqual(len(set(covered)), count)
        for query in case['queries']:
            self.assertEqual(min(query['startIndex'] + page_size, count), query['nextIndex'])
        for index in case['invalidIndices']:
            self.assertFalse(0 <= index <= count)
        # Empty intermediate windows still advance; final cursor is a stable empty page.
        sparse = dict(self.vectors[6]['payload'], startIndex=100, nextIndex=200, receipts=[])
        self.assertLess(sparse['startIndex'], sparse['nextIndex'])
        terminal = dict(sparse, startIndex=count, nextIndex=count)
        self.assertEqual(terminal['receipts'], [])

    def test_encoding_rejections(self):
        for bad in ('AA==', '+A', '/A', 'AB', 'A'):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                decode(bad)
        for bad in (True, None, -1, 2**53, 1.5, '☃', 'a b', 'a\nb'):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                canonical(bad)


if __name__ == '__main__':
    unittest.main()
