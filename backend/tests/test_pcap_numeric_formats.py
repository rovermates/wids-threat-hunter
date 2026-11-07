import unittest
import tempfile
import csv,io,sys,threading
from pathlib import Path
from backend.core.pcap_parser import _frame,FIELDS,PcapError,iter_pcap_chunks
from backend.tests.pcap_fixtures import write_pcap
from backend.live.capture import batches

class NumericFormatTests(unittest.TestCase):
    def records(self):
        with tempfile.TemporaryDirectory() as folder:
            raw=next(iter_pcap_chunks(write_pcap(Path(folder)/'test.pcap',count=1)))
            return raw[list(FIELDS)].astype(str).values.tolist()

    def test_hexadecimal_enum_values_match_decimal(self):
        records=self.records();expected=_frame(records,'fixture')
        records[0][FIELDS.index('wlan.fc.type')]='0x0000'
        records[0][FIELDS.index('wlan.fc.subtype')]='0x0008'
        actual=_frame(records,'fixture')
        self.assertEqual(actual.frame_type.iloc[0],expected.frame_type.iloc[0])
        self.assertEqual(actual.frame_subtype.iloc[0],expected.frame_subtype.iloc[0])

    def test_hex_does_not_bypass_ranges_or_accept_invalid_syntax(self):
        for value in ['0x0004','0xzz','2garbage','-1']:
            records=self.records();records[0][FIELDS.index('wlan.fc.type')]=value
            with self.assertRaises(PcapError):_frame(records,'fixture')

    def test_live_rejects_invalid_row_and_reports_it_without_losing_valid_row(self):
        records=self.records();bad=list(records[0]);bad[FIELDS.index('wlan.fc.type')]='0xffff'
        records[0][FIELDS.index('frame.number')]='2'
        output=io.StringIO();csv.writer(output,delimiter='\t').writerows([bad,records[0]])
        quality={}
        frames=list(batches([sys.executable,'-c','import sys;sys.stdout.write('+repr(output.getvalue())+')'],threading.Event(),diagnostics=quality))
        self.assertEqual(sum(len(f) for f in frames),1)
        self.assertEqual(quality['rejected_frames'],1)
        self.assertIn('wlan.fc.type',quality['last_rejection'])
