"""Task 12 executable contract oracle; does not implement either native transport."""
import copy
import json
import unittest

from test_v2_contract import ROOT, canonical, decode, sha, validate_manifest, verify

MODE = 'stream-offset-v1'
FILE_MAX = 68719476736
BATCH_MAX = 137438953472
CHUNK_MAX = 1048576


def valid_files(files):
    """Reuse ordinary v2 name/ID validation without weakening its size/digest rules."""
    if not 1 <= len(files) <= 10000:
        return False
    total = 0
    normalized = []
    for f in files:
        if set(f) != {'fileId', 'length', 'maxSize', 'name', 'sourceTag'}:
            return False
        limit = f['maxSize']
        if type(limit) is not int or not 0 <= limit <= FILE_MAX:
            return False
        length = f['length']
        if length != {'kind': 'unknown'} and not (
                isinstance(length, dict) and set(length) == {'kind', 'value'} and
                length['kind'] == 'known' and type(length['value']) is int and
                length['value'] == limit):
            return False
        try:
            if len(decode(f['sourceTag'])) != 32:
                return False
        except ValueError:
            return False
        total += limit
        normalized.append(dict(fileId=f['fileId'], name=f['name'], size=0, digest=sha(b'')))
    return total <= BATCH_MAX and validate_manifest(normalized)


def finalize(case):
    raw = bytes.fromhex(case['stagedHex'])
    if not case['live']:
        return 'unauthorized'
    if case['size'] > case['maxSize']:
        return 'stream-limit'
    if len(raw) != case['size'] or (case['knownSize'] is not None and case['size'] != case['knownSize']):
        return 'length-mismatch'
    return 'saved' if sha(raw) == case['digest'] else 'digest-mismatch'


class PrefixOracle:
    """Small byte fixtures only; durable checkpoints are modeled, not real disk writes."""
    def __init__(self, maximum=16):
        self.prefix = b''
        self.checkpoint = 0
        self.maximum = maximum
        self.live = True
        self.saved = False

    def chunk(self, offset, checkpoint, body, declared_length, digest, live_at_commit=True):
        if not self.live:
            return 'unauthorized'
        if offset != len(self.prefix) or checkpoint != self.checkpoint or self.saved:
            return 'checkpoint-conflict'
        if not 1 <= declared_length <= CHUNK_MAX or offset + declared_length > self.maximum:
            return 'stream-limit'
        if not live_at_commit:
            return 'unauthorized'
        if len(body) != declared_length or sha(body) != digest:
            return 'rollback'
        self.prefix += body
        self.checkpoint += 1
        return 'committed'


class StreamingContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT/'fixtures/streaming-v2-vectors.json').read_text())
        cls.cases = json.loads((ROOT/'fixtures/streaming-v2-cases.json').read_text())
        cls.vectors = cls.fixture['vectors']
        cls.files = cls.vectors[0]['payload']['files']

    def test_signed_vectors_and_mutated_bindings(self):
        for v in self.vectors:
            with self.subTest(operation=v['operation'], signer=v['signer']):
                raw = canonical(v['payload'])
                msg = b'QuickDrop-v2/' + v['operation'].encode() + b'\n' + raw
                key = decode(self.fixture['keys'][v['signer']]['publicKey'])
                signature = decode(v['envelope']['signature'])
                self.assertEqual(decode(v['signedBytes']), msg)
                self.assertEqual(decode(v['envelope']['payload']), raw)
                self.assertTrue(verify(key, msg, signature))
                other = 'receiver' if v['signer'] == 'sender' else 'sender'
                self.assertFalse(verify(decode(self.fixture['keys'][other]['publicKey']), msg, signature))
                self.assertFalse(verify(key, msg.replace(b'QuickDrop-v2/', b'QuickDrop-v1/'), signature))
                self.assertFalse(verify(key, b'QuickDrop-v2/receipt\n' + raw, signature))
                for field in v['payload']:
                    changed = copy.deepcopy(v['payload'])
                    changed[field] = 'mutated'
                    self.assertFalse(verify(key, b'QuickDrop-v2/' + v['operation'].encode() + b'\n' + canonical(changed), signature), field)

    def test_golden_hashes_and_message_chain(self):
        offer, approval, _, chunk, ack, query, status, finish, receipt, page_query, page = [v['payload'] for v in self.vectors]
        self.assertTrue(valid_files(offer['files']))
        self.assertEqual(sha(canonical(dict(files=offer['files'], mode=MODE))), self.fixture['manifestHash'])
        self.assertNotEqual(sha(canonical(offer['files'])), self.fixture['manifestHash'])
        self.assertEqual(chunk['chunkDigest'], 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertEqual(self.fixture['emptyDigest'], 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
        self.assertEqual(sha(bytes.fromhex(self.fixture['sourceHex'])), finish['digest'])
        self.assertEqual(ack['requestHash'], sha(canonical(chunk)))
        self.assertEqual(ack['offset'], chunk['offset'] + chunk['length'])
        self.assertEqual(ack['prefixDigest'], finish['digest'])
        self.assertNotEqual(chunk['checkpointId'], ack['checkpointId'])
        self.assertEqual(ack['checkpointId'], finish['checkpointId'])
        self.assertEqual(status['requestId'], query['requestId'])
        self.assertEqual(status['offset'], finish['size'])
        self.assertEqual(approval['mode'], receipt['mode'])
        self.assertEqual(finish['sourceTag'], receipt['sourceTag'])
        for field in ('digest', 'size', 'fileId'):
            self.assertEqual(finish[field], receipt[field])
        for v in self.vectors:
            for field in ('manifestHash', 'sessionId', 'transferId'):
                self.assertEqual(v['payload'][field], offer[field])
        self.assertEqual(page['startIndex'], page_query['startIndex'])
        self.assertEqual(page['nextIndex'], len(self.files))
        self.assertEqual(page['receipts'], [self.vectors[8]['envelope']])
        # Worst DER signature and expanded nested envelopes, 100 receipts.
        worst = dict(self.vectors[8]['envelope'], signature='A' * 96)
        worst_page = dict(page, receipts=[worst] * 100)
        # base64 expansion, with rounding, plus outer signature/JSON allowance.
        self.assertLess(4 * ((len(canonical(worst_page)) + 2) // 3) + 256, 256 * 1024)

    def test_manifest_boundaries_and_old_mode_unchanged(self):
        self.assertFalse(validate_manifest(self.files))
        for maximum, accepted in [(0, True), (FILE_MAX, True), (FILE_MAX + 1, False), (-1, False), (True, False)]:
            files = copy.deepcopy(self.files)
            files[0]['maxSize'] = maximum
            self.assertEqual(valid_files(files), accepted)
        for length, accepted in [({'kind':'known','value':16}, True), ({'kind':'known','value':15}, False),
                                 ({'kind':'unknown','value':0}, False), ({'kind':'unknown'}, True),
                                 ({'kind':'known','value':True}, False), ({'kind':'other'}, False)]:
            files = copy.deepcopy(self.files); files[0]['length'] = length
            self.assertEqual(valid_files(files), accepted)
        for field, value in [('sourceTag','bad'), ('name','Li4'), ('extra',0)]:
            files = copy.deepcopy(self.files); files[0][field] = value
            self.assertFalse(valid_files(files))
        self.assertFalse(valid_files([]))
        self.assertFalse(valid_files(self.files * 2))
        # Distinct IDs, at and one byte above the aggregate bound; no huge files allocated.
        files = [dict(self.files[0], maxSize=FILE_MAX), dict(self.files[0], fileId=self.vectors[0]['payload']['transferId'], maxSize=FILE_MAX)]
        self.assertTrue(valid_files(files))
        files.append(dict(self.files[0], fileId=self.files[0]['sourceTag'], maxSize=1))
        self.assertFalse(valid_files(files))
        self.assertEqual(self.fixture['limits']['fileMax'], FILE_MAX)
        self.assertEqual(self.fixture['limits']['batchMax'], BATCH_MAX)
        self.assertEqual(self.fixture['limits']['chunkMax'], CHUNK_MAX)

    def test_manifest_changes_require_new_identity_and_mode(self):
        original = self.fixture['manifestHash']
        for field, value in [('sourceTag', self.vectors[0]['payload']['transferId']),
                             ('maxSize', 15), ('name', 'bmV3LnR4dA'),
                             ('length', {'kind':'known','value':16})]:
            files = copy.deepcopy(self.files)
            files[0][field] = value
            self.assertTrue(valid_files(files))
            self.assertNotEqual(sha(canonical(dict(files=files, mode=MODE))), original)
        self.assertNotEqual(sha(canonical(dict(files=self.files, mode='other'))), original)

    def test_storage_reservations_are_aggregate_and_bounded(self):
        limits = self.fixture['limits']
        reserve = 64 * 1024 * 1024
        def admit(incoming, peer_retained, global_retained, free, other_reservations):
            # Free already excludes occupied staging: do not subtract it twice.
            return (incoming + peer_retained <= limits['peerStagingMax'] and
                    incoming + global_retained <= limits['globalStagingMax'] and
                    incoming + other_reservations + reserve <= free)
        self.assertTrue(admit(10, 20, 20, reserve+10, 0))
        self.assertFalse(admit(10, 20, 20, reserve+9, 0))
        self.assertFalse(admit(10, 20, 20, reserve+10, 1))
        self.assertFalse(admit(1, limits['peerStagingMax'], 0, reserve+1, 0))
        self.assertFalse(admit(1, 0, limits['globalStagingMax'], reserve+1, 0))
        # Large-source constraints are arithmetic tests, not huge RAM allocations.
        self.assertTrue(admit(FILE_MAX, 0, 0, reserve+FILE_MAX, 0))

    def test_symmetric_decision_fixtures(self):
        for direction in self.cases['directions']:
            for category in ('negotiation', 'resume', 'finalize', 'recovery'):
                for c in self.cases[category]:
                    with self.subTest(direction=direction, category=category, case=c['name']):
                        if category == 'negotiation':
                            result = ('fail' if c['offerSent'] else 'stream' if c['local'] and c['remote'] else 'ordinary-v2')
                        elif category == 'resume':
                            source, prefix = bytes.fromhex(c['sourceHex']), bytes.fromhex(c['prefixHex'])
                            result = ('resume' if c['available'] and c['stable'] and len(source) >= len(prefix)
                                      and sha(source[:len(prefix)]) == sha(prefix) else 'new-transfer')
                        elif category == 'finalize':
                            result = finalize(c)
                        else:
                            result = {'disconnect':'retain-prefix', 'authorization-expired':'fresh-consent',
                                      'transfer-expired':'tombstone', 'publication-uncertain':'recovery-required',
                                      'receipt-durable':'return-receipt'}.get(c['event'], 'delete-unpublished')
                        self.assertEqual(result, c['expected'])

    def test_checkpoint_commit_rollback_lost_reply_and_expiry(self):
        p = PrefixOracle()
        self.assertEqual(p.chunk(0, 0, b'a', 1, sha(b'a')), 'committed')
        # Lost ACK: receiver's durable prefix is authoritative, not sender's old offset.
        self.assertEqual(p.chunk(0, 0, b'a', 1, sha(b'a')), 'checkpoint-conflict')
        self.assertEqual(p.chunk(2, 1, b'c', 1, sha(b'c')), 'checkpoint-conflict')
        self.assertEqual(p.chunk(1, 1, b'b', 2, sha(b'bc')), 'rollback')
        self.assertEqual(p.chunk(1, 1, b'xx', 2, sha(b'bc')), 'rollback')
        self.assertEqual(p.chunk(1, 1, b'bc', 2, sha(b'bc'), live_at_commit=False), 'unauthorized')
        self.assertEqual((p.prefix, p.checkpoint, p.saved), (b'a', 1, False))
        p.live = False
        self.assertEqual(p.chunk(1, 1, b'bc', 2, sha(b'bc')), 'unauthorized')
        p.live = True  # A new explicit approval, not activity-based deadline extension.
        self.assertEqual(p.chunk(1, 1, b'bc', 2, sha(b'bc')), 'committed')
        self.assertEqual(p.prefix, b'abc')
        self.assertFalse(p.saved)  # Even complete bytes await signed finish and publication.
        self.assertEqual(p.chunk(3, 2, b'', 0, sha(b'')), 'stream-limit')
        self.assertEqual(p.chunk(3, 2, b'x', CHUNK_MAX + 1, sha(b'x')), 'stream-limit')
        self.assertEqual(p.chunk(3, 2, b'x' * 14, 14, sha(b'x' * 14)), 'stream-limit')

    def test_deadlines_are_fixed_and_staging_ttl_is_distinct(self):
        # Equality expires; renewal cannot move original transfer retention.
        retention = self.fixture['limits']['retention']
        ttl = self.fixture['limits']['stagingTTL']
        def decision(now, first_approval, last_chunk, session_end, grant_end):
            if now < first_approval or now >= first_approval + retention:
                return 'gone'
            if now < last_chunk or now >= min(last_chunk + ttl, first_approval + retention):
                return 'delete-prefix'
            return 'write' if now < min(session_end, grant_end) else 'renew'
        self.assertEqual(decision(899, 0, 0, 900, 900), 'write')
        self.assertEqual(decision(900, 0, 0, 900, 900), 'renew')
        self.assertEqual(decision(ttl, 0, 0, ttl+900, ttl+900), 'delete-prefix')
        self.assertEqual(decision(retention, 0, retention-1, retention+900, retention+900), 'gone')
        self.assertEqual(decision(99, 100, 100, 1000, 1000), 'gone')


if __name__ == '__main__':
    unittest.main()
