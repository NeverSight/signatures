"""Kernel-only type ABI, pattern provenance and ambiguity checks."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import build_linux_kernel as kernel

ROOT = SCRIPTS.parent / "linux-kernel"


class LinuxKernelTests(unittest.TestCase):
    def test_text_symbols(self):
        lines = [f"{0x4000 + i * 32:x} T {name}"
                 for i, name in enumerate(sorted(kernel.NAMES))]
        with self.assertRaisesRegex(ValueError, "unbounded"):
            kernel.functions(lines, 0x4000, 1024)
        bounds = kernel.functions(lines + ["40c0 t end"], 0x4000, 1024)
        self.assertEqual(bounds["rb_first"], (0, 32))
        bounds = kernel.functions(["4000 14 T rb_first"] + lines[1:] +
                                  ["40c0 t end"], 0x4000, 1024)
        self.assertEqual(bounds["rb_first"], (0, 20))

    def test_crc_and_collision(self):
        self.assertEqual(kernel.crc16(b"123456789"), 0x6e90)
        body = bytes(range(64))
        names = {"rb_first": (0, 64)}
        def matches(pattern, text):
            return list(kernel.collisions({pattern: "rb_first"}, text, names))

        self.assertEqual(matches(body, body + body[:-1]), [])
        self.assertEqual(matches(body, body + body), [body])
        self.assertEqual(matches(body[:32], body), [body[:32]])

    def test_sources(self):
        for target in kernel.TARGETS.values():
            directory = ROOT / target
            sources = json.loads((directory / "rbtree.sources.json").read_text())
            rows = set()
            for source in sources["sources"].values():
                self.assertRegex(source["text_sha256"], "^[a-f0-9]{64}$")
                # The PAT public name follows :0000, before any literal tail.
                included = {s.split()[5] for s in source["patterns"]}
                self.assertTrue(included.isdisjoint(source["ambiguous"]))
                self.assertEqual(included | set(source["ambiguous"]), kernel.NAMES)
                rows.update(source["patterns"])
            self.assertEqual((directory / "rbtree.pat").read_text().splitlines(),
                             sorted(rows) + ["---"])

    @unittest.skipUnless(shutil.which("clang"), "requires a cross-target clang")
    def test_layouts(self):
        source = r"""
#include "LinuxKernel.h"
#define SIZE(t, n) _Static_assert(sizeof(t) == (n), #t)
#define OFFSET(t, f, n) _Static_assert(__builtin_offsetof(t, f) == (n), #t "." #f)
#define P __SIZEOF_POINTER__
SIZE(s8, 1); SIZE(s16, 2); SIZE(s32, 4); SIZE(s64, 8);
SIZE(u8, 1); SIZE(u16, 2); SIZE(u32, 4); SIZE(u64, 8);
SIZE(uid_t, 4); SIZE(gid_t, 4); SIZE(pid_t, 4); SIZE(irq_hw_number_t, P);
SIZE(time64_t, 8); SIZE(timeu64_t, 8); SIZE(ktime_t, 8);
SIZE(kuid_t, 4); SIZE(kgid_t, 4); SIZE(atomic_t, 4);
SIZE(struct list_head, 2*P); OFFSET(struct list_head, prev, P);
SIZE(struct hlist_head, P); SIZE(struct hlist_node, 2*P);
OFFSET(struct hlist_node, pprev, P);
SIZE(struct llist_head, P); SIZE(struct llist_node, P);
SIZE(struct rb_node, 3*P); OFFSET(struct rb_node, rb_right, P);
OFFSET(struct rb_node, rb_left, 2*P);
SIZE(struct rb_root, P); SIZE(struct rb_root_cached, 2*P);
OFFSET(struct rb_root_cached, rb_leftmost, P);
SIZE(struct callback_head, 2*P); OFFSET(struct callback_head, func, P);
SIZE(rcu_callback_t, P); SIZE(call_rcu_func_t, P);
SIZE(struct refcount_struct, 4); SIZE(refcount_t, 4); SIZE(struct kref, 4);
SIZE(struct timespec64, 8+P); OFFSET(struct timespec64, tv_nsec, 8);
SIZE(struct itimerspec64, 2*(8+P));
SIZE(struct iovec, 2*P); OFFSET(struct iovec, iov_len, P);
SIZE(struct kvec, 2*P); OFFSET(struct kvec, iov_len, P);
SIZE(guid_t, 16); SIZE(uuid_t, 16);
"""
        for arch in ("aarch64", "x86_64", "i386"):
            with self.subTest(arch=arch):
                subprocess.run(["clang", "-target", arch + "-linux-gnu",
                                "-ffreestanding", "-std=c11", "-I", str(ROOT),
                                "-fsyntax-only", "-x", "c", "-"],
                               input=source, text=True, check=True)


if __name__ == "__main__":
    unittest.main()
