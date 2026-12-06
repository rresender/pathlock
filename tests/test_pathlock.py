import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pathlock import build, ciphers, gen, header, mixes  # noqa: E402
from pathlock.ciphers import chacha20, rc4, salsa20, xtea_ctr  # noqa: E402

KEY, SECRET = b"open_sesame!", b"FLAG{paths_all_the_way_down_and_then_some}"


class CipherVectors(unittest.TestCase):
    """Published test vectors, so the Python side is right before we compare it with C."""

    def test_chacha20_quarter_round_rfc8439_2_1_1(self):
        self.assertEqual(
            chacha20.quarter_round(0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567),
            (0xEA2A92F4, 0xCB1CF8CE, 0x4581472E, 0x5881C4BB))

    def test_chacha20_block_rfc8439_2_3_2(self):
        out = chacha20.block(bytes(range(32)), 1, bytes.fromhex("000000090000004a00000000"))
        self.assertEqual(out[:16].hex(), "10f1e7e4d13b5915500fdd1fa32071c4")

    def test_salsa20_quarter_round_spec(self):
        self.assertEqual(salsa20.quarter_round(1, 0, 0, 0),
                         (0x08008145, 0x00000080, 0x00010200, 0x20500000))

    def test_rc4_wikipedia(self):
        self.assertEqual(rc4.keystream(b"Key", 9), bytes(a ^ b for a, b in zip(
            b"Plaintext", bytes.fromhex("bbf316e8d940af0ad3"))))
        self.assertEqual(bytes(a ^ b for a, b in zip(b"pedia", rc4.keystream(b"Wiki", 5))).hex(),
                         "1021bf0420")

    def test_xtea_block(self):
        k = tuple(int.from_bytes(bytes.fromhex("000102030405060708090a0b0c0d0e0f")[i:i + 4], "big")
                  for i in range(0, 16, 4))
        v0, v1 = xtea_ctr.encrypt_block(0x41424344, 0x45464748, k)
        self.assertEqual(f"{v0:08x}{v1:08x}", "497df3d072612cb5")

    def test_every_cipher_roundtrips(self):
        for name in ciphers.NAMES:
            c = ciphers.get(name)
            key, iv, msg = bytes(range(32)), bytes(c.IV_LEN), b"y" * 150
            self.assertEqual(c.encrypt(key, iv, c.encrypt(key, iv, msg)), msg, name)


class GenerateAndSolve(unittest.TestCase):
    def test_unique_live_path_is_the_key(self):
        for name in ciphers.NAMES:
            for seed in range(4):
                for depth in (0, 3, 8):
                    p = gen.build(KEY, SECRET, decoy_depth=depth, seed=seed, cipher=name)
                    self.assertEqual(p.live_paths(), [KEY], (name, seed, depth))
                    self.assertTrue(p.decrypt(KEY).startswith(SECRET), name)

    def test_every_bit_order(self):
        for order in ("lsb", "msb", "shuffle"):
            for seed in range(4):
                p = gen.build(KEY, SECRET, seed=seed, bit_order=order)
                self.assertEqual(p.live_paths(), [KEY], (order, seed))
                q = header.parse(header.render(p))
                self.assertEqual((q.bit_order, q.order), (p.bit_order, p.order))
                self.assertEqual(q.live_paths(), [KEY])

    def test_bit_orders_read_differently(self):
        from pathlock.tree import bit_positions, licence_bits
        self.assertEqual(licence_bits(b"A", bit_positions("lsb", 8)), [1, 0, 0, 0, 0, 0, 1, 0])
        self.assertEqual(licence_bits(b"A", bit_positions("msb", 8)), [0, 1, 0, 0, 0, 0, 0, 1])

    def test_every_mix(self):
        for name in mixes.NAMES:
            for seed in range(4):
                p = gen.build(KEY, SECRET, seed=seed, mix=name)
                self.assertEqual(p.live_paths(), [KEY], (name, seed))
                self.assertEqual(header.parse(header.render(p)).mix, name)

    def test_mix_depends_on_every_node(self):
        # a different node value must give a different hash, or a node could be skipped
        for name in mixes.NAMES:
            outs = {mixes.apply(name, 0x12345678, v, 13, 0x9E3779B1) for v in range(2000)}
            self.assertEqual(len(outs), 2000, name)

    def test_extra_live_paths_do_not_decrypt(self):
        for order in ("lsb", "msb", "shuffle"):
            for k in (1, 3, 8):
                p = gen.build(KEY, SECRET, seed=k, extra_live=k, bit_order=order)
                paths = p.live_paths()
                self.assertEqual(len(paths), 1 + k, (order, k))
                self.assertIn(KEY, paths)
                good = [x for x in paths if p.decrypt(x).startswith(b"FLAG{")]
                self.assertEqual(good, [KEY])
                self.assertTrue(all(0x21 <= c < 0x7F for x in paths if x != KEY for c in x))

    def test_fake_keys_look_like_the_real_one(self):
        import random
        real = b"r3v3rs3_m3!"
        for seed in range(20):
            for fake in gen._fake_keys(real, 8, random.Random(seed)):
                self.assertNotEqual(fake, real)
                self.assertEqual(len(fake), len(real))
                diff = sum(a != b for a, b in zip(fake, real))
                self.assertLessEqual(diff, 3, fake)          # a typo, not a rewrite

    def test_fake_keys_on_tiny_key(self):
        import random
        self.assertEqual(len(gen._fake_keys(b"7", 32, random.Random(0))), 32)

    def test_levels(self):
        for level, preset in gen.LEVELS.items():
            p = gen.build(KEY, SECRET, seed=4, **preset)
            self.assertEqual(p.count_live(), 1 + preset["extra_live"], level)
            self.assertTrue(p.decrypt(KEY).startswith(SECRET), level)

    def test_wrong_key_fails(self):
        for name in ciphers.NAMES:
            p = gen.build(KEY, SECRET, seed=1, cipher=name)
            self.assertFalse(p.decrypt(b"open_sesame?").startswith(b"FLAG{"), name)

    def test_random_cipher_is_seeded(self):
        picks = {gen.build(KEY, SECRET, seed=s, cipher="random").cipher for s in range(30)}
        self.assertEqual(picks, set(ciphers.NAMES))
        self.assertEqual(gen.build(KEY, SECRET, seed=5, cipher="random").cipher,
                         gen.build(KEY, SECRET, seed=5, cipher="random").cipher)

    def test_seed_is_reproducible(self):
        self.assertEqual(header.render(gen.build(KEY, SECRET, seed=7)),
                         header.render(gen.build(KEY, SECRET, seed=7)))

    def test_header_roundtrip(self):
        for name in ciphers.NAMES:
            p = gen.build(KEY, SECRET, nodes=900, seed=3, cipher=name)
            q = header.parse(header.render(p))
            self.assertEqual((q.nodes, q.roots, q.iv, q.ciphertext, q.prefix, q.cipher),
                             (p.nodes, p.roots, p.iv, p.ciphertext, p.prefix, p.cipher))
            self.assertEqual(q.live_paths(), [KEY])

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            gen.build(b"ok", b"nope{x}")
        with self.assertRaises(ValueError):
            gen.build(b"tab\there", SECRET)
        with self.assertRaises(ValueError):
            gen.build(KEY, SECRET, cipher="des")
        with self.assertRaises(ValueError):
            gen.build(KEY, SECRET, mix="md5")
        with self.assertRaises(ValueError):
            gen.build(KEY, SECRET, extra_live=99)


class BuildCommands(unittest.TestCase):
    def cmd(self, target="Linux", **kw):
        kw.setdefault("cc", "gcc")
        return build.command(Path("c.c"), Path("bin"), build.BuildOptions(**kw), target_os=target)

    def test_linux_flags(self):
        self.assertEqual(self.cmd(), [["gcc", "-O2", "-s", "-o", "bin", "c.c"]])
        self.assertIn("-no-pie", self.cmd(pie=False)[0])
        self.assertIn("-pie", self.cmd(pie=True)[0])
        self.assertIn("-static", self.cmd(static=True)[0])
        self.assertIn("-static-pie", self.cmd(static=True, pie=True)[0])
        self.assertNotIn("-s", self.cmd(strip=False)[0])
        c = self.cmd(opt="0", extra=("-m32",))[0]
        self.assertEqual(c[1], "-O0")
        self.assertIn("-m32", c)

    def test_macos_strips_after_linking_and_refuses_impossible(self):
        self.assertEqual(self.cmd("Darwin")[1], ["strip", "bin"])
        with self.assertRaises(ValueError):
            self.cmd("Darwin", pie=False)
        with self.assertRaises(ValueError):
            self.cmd("Darwin", static=True)

    @unittest.skipUnless(shutil.which("cc") and shutil.which("nm"), "needs cc and nm")
    def test_strip_removes_function_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            p = gen.build(KEY, SECRET, seed=2)
            (out / "tables.h").write_text(header.render(p))
            (out / "crackme.c").write_text(header.render_source(p))
            names = lambda: subprocess.run(["nm", str(out / "crackme")], capture_output=True,
                                           text=True).stdout
            build.compile_crackme(out, build.BuildOptions(opt="0", strip=False))
            self.assertIn("derive_key", names())
            build.compile_crackme(out, build.BuildOptions(opt="0"))
            self.assertNotIn("derive_key", names())


@unittest.skipUnless(shutil.which("cc"), "no C compiler")
class CompiledCrackme(unittest.TestCase):
    """The C half of every plugin must agree with the Python half."""

    def test_binary_accepts_only_the_key(self):
        combos = ([dict(cipher=c) for c in ciphers.NAMES] + [dict(mix=m) for m in mixes.NAMES]
                  + [dict(bit_order="msb"), dict(cipher="rc4", bit_order="shuffle")]
                  + [dict(gen.LEVELS[lv]) for lv in gen.LEVELS])
        for opts in combos:
            with self.subTest(**opts), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                opts.setdefault("nodes", 700)
                opts.setdefault("decoy_depth", 5)
                p = gen.build(KEY, SECRET, seed=11, **opts)
                (out / "tables.h").write_text(header.render(p))
                (out / "crackme.c").write_text(header.render_source(p))
                subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                                "-o", str(out / "crackme"), str(out / "crackme.c")], check=True)

                run = lambda s: subprocess.run([str(out / "crackme")], input=s, capture_output=True)
                good = run(KEY + b"\n")
                self.assertEqual(good.returncode, 0)
                self.assertIn(SECRET, good.stdout)
                bad = run(b"open_sesame?\n")
                self.assertEqual(bad.returncode, 1)
                self.assertIn(b"Access denied.", bad.stdout)


if __name__ == "__main__":
    unittest.main()
