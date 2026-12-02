"""
Tests for the extension's sender memory (extension/memory.js), run with Node.
Uses an in-memory stand-in for chrome.storage.
"""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

MEMORY_JS = Path(__file__).parent.parent / "extension" / "memory.js"
NODE = shutil.which("node")

HARNESS = """
const M = require(%s);
let saved = null;
const store = { get: async () => saved, set: async (v) => { saved = JSON.parse(JSON.stringify(v)); },
                remove: async () => { saved = null; } };
const mem = M.create(store);
(async () => { const out = await (async () => { %s })(); console.log(JSON.stringify(out)); })()
  .catch((e) => { console.error(e); process.exit(1); });
"""


def run_js(code):
    script = HARNESS % (json.dumps(str(MEMORY_JS)), code)
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


MOM = {"name": "mom", "address": "mom.smith@gmail.com", "free_mail": True, "message": "m1"}


@unittest.skipUnless(NODE, "Node.js not installed")
class TestSenderMemory(unittest.TestCase):
    def test_empty_memory_knows_nothing(self):
        r = run_js(f"return mem.lookup({json.dumps(MOM)});")
        self.assertEqual(r["address_seen"], 0)
        self.assertFalse(r["name_known"])
        self.assertEqual(r["learned_senders"], 0)

    def test_learning_then_new_address_for_same_name(self):
        r = run_js(f"""
            await mem.learn({json.dumps(MOM)});
            await mem.learn({{...{json.dumps(MOM)}, message: "m2"}});
            return [await mem.lookup({json.dumps(MOM)}),
                    await mem.lookup({{name: "mom", address: "mom.smith.help@gmail.com", free_mail: true}})];
        """)
        same, other = r
        self.assertEqual(same["address_seen"], 2)
        self.assertEqual(same["other_addresses_for_name"], 0)
        self.assertEqual(other["address_seen"], 0)
        self.assertTrue(other["name_known"])
        self.assertEqual(other["other_addresses_for_name"], 1)
        self.assertTrue(other["name_used_free_mail"])

    def test_same_email_opened_twice_counts_once(self):
        r = run_js(f"""
            await mem.learn({json.dumps(MOM)});
            await mem.learn({json.dumps(MOM)});
            return await mem.lookup({json.dumps(MOM)});
        """)
        self.assertEqual(r["address_seen"], 1)

    def test_storage_holds_no_names_or_addresses(self):
        r = run_js(f"await mem.learn({json.dumps(MOM)}); return saved;")
        text = json.dumps(r)
        self.assertNotIn("mom", text)
        self.assertNotIn("gmail", text)
        self.assertEqual(len(r["salt"]), 32)

    def test_salt_differs_between_installs(self):
        r = run_js(f"""
            await mem.learn({json.dumps(MOM)}); const a = saved;
            saved = null; await mem.learn({json.dumps(MOM)}); const b = saved;
            return [a.salt !== b.salt, Object.keys(a.addrs)[0] !== Object.keys(b.addrs)[0]];
        """)
        self.assertEqual(r, [True, True])

    def test_forget_erases_everything(self):
        r = run_js(f"await mem.learn({json.dumps(MOM)}); await mem.forget(); return [saved, await mem.count()];")
        self.assertEqual(r, [None, 0])

    def test_bad_input_is_ignored(self):
        r = run_js("""
            return [await mem.lookup(null), await mem.lookup({address: 5}), await mem.learn({address: "no-at-sign"}),
                    await mem.learn("x")];
        """)
        self.assertEqual(r, [None, None, False, False])

    def test_corrupt_storage_starts_fresh(self):
        r = run_js(f"saved = {{v: 99, junk: true}}; return await mem.lookup({json.dumps(MOM)});")
        self.assertEqual(r["learned_senders"], 0)

    def test_addresses_per_name_are_capped(self):
        r = run_js("""
            for (let i = 0; i < 15; i++) await mem.learn({name: "dana", address: `d${i}@x.example`, message: `m${i}`});
            return (await mem.lookup({name: "dana", address: "new@x.example"})).other_addresses_for_name;
        """)
        self.assertEqual(r, 10)
