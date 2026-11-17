import struct
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import oursword_emu as emu_mod  # noqa: E402

KC_DIR = Path("C:/Users/keepa/Downloads/kernelcache_diff")


def make_emu(**kwargs):
    base = 0xFFFFFFF007004000
    header = (struct.pack("<II", 0xFEEDFACF, 0x0100000C)
              + struct.pack("<II", 0x00000002, 0x0000000C))
    params = dict(label="test", kernel_base=base, kernel_header=header,
                  pac_trap=True, oob_hit=True)
    params.update(kwargs)
    return emu_mod.OurSwordEmu(**params)


def run_chain(**kwargs):
    params = dict(socket_count=64, search_mappings=1, offsets_per_mapping=8)
    params.update(kwargs)
    emu = make_emu(fault=params.pop("fault", "none"),
                   oob_hit=params.pop("oob_hit", True),
                   foreign_oracle=params.pop("foreign_oracle", False))
    logs = []
    chain = emu_mod.Chain(emu, "Dopamine", logs.append)
    chain.logs = logs
    ok = chain.run(**params)
    return ok, chain, emu


class TestChainEndToEnd(unittest.TestCase):
    def test_clean_run_passes_every_stage(self):
        ok, chain, _ = run_chain()
        self.assertTrue(ok, "the emulated chain must pass every stage")
        stages = {name: good for name, good, _ in chain.stages}
        self.assertTrue(all(stages.values()), stages)

    def test_run_reaches_the_kernel_base(self):
        ok, chain, _ = run_chain()
        self.assertTrue(ok)
        self.assertEqual(chain.kernel_base, 0xFFFFFFF007004000)

    def test_primitive_reads_and_writes_kernel_memory(self):
        ok, chain, emu = run_chain()
        self.assertTrue(ok)
        addr = emu.heap_base + 0x3000
        emu.kernel.write_u64(addr, 0x1122334455667788)
        self.assertEqual(chain.early_kread64(addr), 0x1122334455667788)
        chain.early_kwrite64(addr, 0xDEADBEEFCAFEBABE)
        self.assertEqual(emu.kernel.read_u64(addr), 0xDEADBEEFCAFEBABE)

    def test_leak_sockets_forever_bumps_the_usecount(self):
        ok, chain, emu = run_chain()
        self.assertTrue(ok)
        so = emu.kernel.read_u64(chain.control_socket_pcb + emu_mod.OFF_INPCB_SOCKET)
        before = emu.kernel.read_u64(so + emu_mod.OFF_SOCKET_USECOUNT)
        self.assertGreater(before, 0x0000100100001001)


class TestHarnessHasTeeth(unittest.TestCase):
    """A harness that cannot fail proves nothing: each injected fault must
    be caught."""

    def test_no_physical_window_breaks_the_chain(self):
        ok, _, _ = run_chain(oob_hit=False)
        self.assertFalse(ok)

    def test_wrong_list_geometry_is_detected(self):
        ok, chain, _ = run_chain(fault="list")
        self.assertFalse(ok)
        stages = {name: good for name, good, _ in chain.stages}
        self.assertFalse(stages.get("le_prev - 0x20 is the newer list neighbour", False))

    def test_wrong_gencnt_offset_is_detected(self):
        ok, _, _ = run_chain(fault="gencnt")
        self.assertFalse(ok)

    def test_write_into_a_pac_protected_field_is_detected(self):
        ok, chain, emu = run_chain(fault="pac")
        self.assertFalse(ok)
        self.assertTrue(emu.pac_traps)
        self.assertIsNotNone(emu.vm_fault_validate_cs())

    def test_a_foreign_list_neighbour_aborts_the_chain(self):
        """If the newer neighbour is not our socket, the chain must abort
        instead of moving data in a foreign process' filter buffer."""
        ok, chain, _ = run_chain(fault="neighbour")
        self.assertFalse(ok)
        self.assertTrue(any("not our rw socket" in msg for msg in chain.logs),
                        chain.logs)

    def test_a_single_foreign_neighbour_is_skipped_and_the_chain_recovers(self):
        """The probe rejects a candidate whose newer neighbour is foreign and
        the scan continues with the next candidate."""
        ok, chain, _ = run_chain(fault="one-foreign")
        self.assertTrue(ok, "the chain must continue with the next candidate")
        self.assertTrue(any("not our rw socket" in msg for msg in chain.logs),
                        chain.logs)
        self.assertGreater(chain.control_idx, 0,
                           "the first candidate must have been rejected")

    def test_the_rejected_candidate_leaves_no_wild_filter_pointer(self):
        """The probe restores the original filter pointer, so the rejected
        socket stays a normal socket."""
        ok, chain, emu = run_chain(fault="one-foreign")
        self.assertTrue(ok)
        rejected = chain.socket_pcb_ids[0]
        pcb = emu.inpcbs[0]
        ptr = emu.kernel.read_u64(pcb + emu_mod.OFF_INPCB_ICMP6FILT)
        sock = next(s for s in emu.sockets.values() if s.pcb_addr == pcb)
        self.assertEqual(ptr, sock.filter_addr)


class TestSharedHeapScenarios(unittest.TestCase):
    """The kernel heap is shared: the window can show other processes' data."""

    def test_a_foreign_oracle_in_front_of_ours_is_skipped(self):
        ok, chain, emu = run_chain(foreign_oracle=True)
        self.assertTrue(ok, "a foreign name occurrence must not stop the scan")
        stages = {name: good for name, good, _ in chain.stages}
        self.assertTrue(stages["physical OOB -> inpcb located and icmp6filt corrupted"])

    def test_the_found_inpcb_is_ours(self):
        ok, chain, _ = run_chain(foreign_oracle=True)
        self.assertTrue(ok)
        self.assertIn(chain.socket_pcb_ids[chain.control_idx], chain.target_inp_gencnt)

    def test_the_foreign_name_really_is_in_the_window(self):
        """Otherwise the skip path would never be exercised."""
        ok, chain, emu = run_chain(foreign_oracle=True)
        self.assertTrue(ok)
        page = emu.heap_page_starts[0]
        window = emu.kernel.read(page + 0x100, 0xf00)
        offsets = []
        start = 0
        while True:
            idx = window.find(b"Dopamine", start)
            if idx < 0:
                break
            offsets.append(idx)
            start = idx + 1
        self.assertGreaterEqual(len(offsets), 2,
                                "the window must show the foreign and our own name")


class TestXnuSocketOptionSemantics(unittest.TestCase):
    """bsd/netinet6/icmp6.c:3083 icmp6_ctloutput, PRCO_SETOPT/GETOPT."""

    def setUp(self):
        self.emu = make_emu()
        self.fd = self.emu.socket_icmp6()

    def test_set_and_get_copy_through_the_pointer(self):
        data = bytes(range(32))
        self.assertEqual(self.emu.setsockopt_filter(self.fd, data), 0)
        errno, got = self.emu.getsockopt_filter(self.fd, 0x20)
        self.assertEqual(errno, 0)
        self.assertEqual(got, data)

    def test_null_filter_pointer_is_einval(self):
        sock = self.emu.sockets[self.fd]
        self.emu.kernel.write_u64(sock.pcb_addr + emu_mod.OFF_INPCB_ICMP6FILT, 0)
        self.assertEqual(self.emu.setsockopt_filter(self.fd, b"\x00" * 32),
                         emu_mod.EINVAL)
        errno, _ = self.emu.getsockopt_filter(self.fd, 0x20)
        self.assertEqual(errno, emu_mod.EINVAL)

    def test_wrong_length_is_emsgsize(self):
        self.assertEqual(self.emu.setsockopt_filter(self.fd, b"\x00" * 16),
                         emu_mod.EMSGSIZE)

    def test_get_clamps_to_the_filter_size(self):
        self.emu.setsockopt_filter(self.fd, bytes(range(32)))
        errno, got = self.emu.getsockopt_filter(self.fd, 0x100)
        self.assertEqual(errno, 0)
        self.assertEqual(len(got), 32)

    def test_zero_length_clears_the_filter(self):
        # RFC 3542: a zero length set installs "pass all"
        # (ICMP6_FILTER_SETPASSALL = memset(filterp, 0xff, 32))
        self.emu.setsockopt_filter(self.fd, bytes(range(32)))
        self.assertEqual(self.emu.setsockopt_filter(self.fd, b""), 0)
        errno, got = self.emu.getsockopt_filter(self.fd, 0x20)
        self.assertEqual(errno, 0)
        self.assertEqual(got, b"\xff" * 32)


class TestKernelStructures(unittest.TestCase):
    def test_the_marker_is_cksum_minus_one_and_hops_minus_one(self):
        emu = make_emu()
        fd = emu.socket_icmp6()
        pcb = emu.sockets[fd].pcb_addr
        marker = emu.kernel.read(pcb + emu_mod.OFF_INPCB_CKSUM, 8)
        self.assertEqual(marker, struct.pack("<Q", 0x0000FFFFFFFFFFFF))

    def test_le_prev_minus_list_next_is_the_newer_neighbour(self):
        emu = make_emu()
        for _ in range(4):
            emu.socket_icmp6()
        emu.link_list()
        for i in range(len(emu.inpcbs) - 1):
            pcb = emu.inpcbs[i]
            le_prev = emu.kernel.read_u64(pcb + emu_mod.OFF_INPCB_LIST_PREV)
            derived = le_prev - emu_mod.OFF_INPCB_LIST_NEXT
            self.assertEqual(derived, emu.inpcbs[i + 1])

    def test_the_newest_element_points_at_the_list_head(self):
        emu = make_emu()
        for _ in range(3):
            emu.socket_icmp6()
        emu.link_list()
        newest = emu.inpcbs[-1]
        le_prev = emu.kernel.read_u64(newest + emu_mod.OFF_INPCB_LIST_PREV)
        self.assertEqual(le_prev, emu.list_head)

    def test_proc_info_reports_the_gencnt_at_0x110(self):
        emu = make_emu()
        fd = emu.socket_icmp6()
        port = emu.fileport_makeport(fd)
        payload = emu.proc_info_socket(port)
        gencnt = struct.unpack_from("<Q", payload, emu_mod.OFF_PROCINFO_GENCNT)[0]
        self.assertEqual(gencnt, emu.sockets[fd].gencnt)


class TestPacModel(unittest.TestCase):
    def test_a_signed_pointer_authenticates(self):
        pac = emu_mod.Pac()
        ptr = 0xFFFFFFF00A000040
        disc = 0x1234
        signed = pac.sign(ptr, disc)
        self.assertTrue(pac.authenticates(signed, disc))

    def test_an_unsigned_write_breaks_the_signature(self):
        pac = emu_mod.Pac()
        ptr = 0xFFFFFFF00A000040
        disc = 0x1234
        signed = pac.sign(ptr, disc)
        broken = (signed & 0x0000FFFFFFFFFFFF) | (0xBEEF << 48)
        self.assertFalse(pac.authenticates(broken, disc))

    def test_the_protected_fields_are_not_written_by_the_chain(self):
        ok, _, emu = run_chain()
        self.assertTrue(ok)
        self.assertEqual(emu.pac_traps, [])
        self.assertIsNone(emu.vm_fault_validate_cs())


class TestRealKernelHeaders(unittest.TestCase):
    """The constants of locate_kernel_base must match the real images."""

    def _header(self, path):
        return emu_mod.kernel_header_bytes(path)

    def test_1878_xs_header_matches_the_exploit_constants(self):
        path = KC_DIR / "kc_1878_xs.decompressed"
        if not path.exists():
            self.skipTest("18.7.8 XS kernelcache is not on this host")
        base, header = self._header(path)
        self.assertEqual(base, 0xFFFFFFF007004000)
        self.assertEqual(struct.unpack_from("<Q", header, 0)[0],
                         0x100000CFEEDFACF)
        self.assertEqual(struct.unpack_from("<Q", header, 8)[0], 0xC00000002)

    def test_1871_header_matches_the_exploit_constants(self):
        path = KC_DIR / "kc_1871.decompressed"
        if not path.exists():
            self.skipTest("18.7.1 kernelcache is not on this host")
        base, header = self._header(path)
        self.assertEqual(base, 0xFFFFFFF007004000)
        self.assertEqual(struct.unpack_from("<Q", header, 0)[0],
                         0x100000CFEEDFACF)
        self.assertEqual(struct.unpack_from("<Q", header, 8)[0], 0xC00000002)


if __name__ == "__main__":
    unittest.main()
