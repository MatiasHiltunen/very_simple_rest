CREATE TABLE ctf_starter_pack (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);

-- Fixed practice challenges for the organizer's starter-event action.
INSERT INTO ctf_starter_pack (id, payload) VALUES (1, '[
  {
    "slug": "sanity-base64-beacon",
    "title": "Base64 Beacon",
    "category": "misc",
    "difficulty": "easy",
    "points": 100,
    "author_handle": "ops_lead",
    "prompt": "An automated telemetry beacon broadcast the following payload on startup:\n\n`RkxBR3t3ZWxjb21lX3RvX2ZsYWdmb3JnZV8yMDI2fQ==`\n\nDecode the payload to recover the flag.",
    "connection_info": "echo ''RkxBR3t3ZWxjb21lX3RvX2ZsYWdmb3JnZV8yMDI2fQ=='' | base64 -d",
    "flag": "FLAG{welcome_to_flagforge_2026}",
    "hintTitle": "Standard encoding",
    "hintBody": "That trailing `==` is a classic Base64 padding signature."
  },
  {
    "slug": "caesar-shift-cipher",
    "title": "Nordic Shift",
    "category": "crypto",
    "difficulty": "easy",
    "points": 150,
    "author_handle": "crypt0_nora",
    "prompt": "We intercepted an old Caesar-shifted message using ROT13:\n\n`SYNT{ebg13_vf_abg_rapelcgvba}`\n\nRecover the original `FLAG{...}` plaintext.",
    "connection_info": null,
    "flag": "FLAG{rot13_is_not_encryption}",
    "hintTitle": "Look at the prefix",
    "hintBody": "Notice how `SYNT` maps to `FLAG` when shifted by 13 letters."
  },
  {
    "slug": "jwt-header-inspect",
    "title": "OpenAPI Recon",
    "category": "web",
    "difficulty": "medium",
    "points": 250,
    "author_handle": "web_hawk",
    "prompt": "A developer accidentally left a hex-encoded secret string in their debug notes:\n\n`464c41477b7673725f706f6c69636965735f72756c657d`\n\nConvert the hex bytes to ASCII to claim the flag.",
    "connection_info": "GET /openapi.json",
    "flag": "FLAG{vsr_policies_rule}",
    "hintTitle": "ASCII hex",
    "hintBody": "`0x46` = ''F'', `0x4c` = ''L'', `0x41` = ''A'', `0x47` = ''G''."
  },
  {
    "slug": "xor-packet-capture",
    "title": "Single-Byte XOR Frame",
    "category": "forensics",
    "difficulty": "medium",
    "points": 300,
    "author_handle": "pcap_sven",
    "prompt": "A suspicious network frame was XOR-masked with a single constant key byte `0x2A`.\n\nHex bytes:\n`6c 66 6b 6d 51 52 45 58 75 4f 4b 59 53 75 4c 46 4b 4d 57`\n\nXOR every byte with `0x2A` to reveal the flag.",
    "connection_info": null,
    "flag": "FLAG{xor_easy_flag}",
    "hintTitle": "Quick Python one-liner",
    "hintBody": "`bytes(b ^ 0x2A for b in bytes.fromhex(''6c666b6d51524558754f4b5953754c464b4d57''))`"
  },
  {
    "slug": "rev-reversed-binary-check",
    "title": "Mirror Crackme",
    "category": "rev",
    "difficulty": "hard",
    "points": 400,
    "author_handle": "ghidra_kai",
    "prompt": "Decompiling `check_license()` reveals the binary compares `input.chars().rev()` against:\n\n`}tsur_ni_esrever{GALF`\n\nWhat input passes the check?",
    "connection_info": null,
    "flag": "FLAG{reverse_in_rust}",
    "hintTitle": "Read right to left",
    "hintBody": "Reverse the entire string character-by-character."
  },
  {
    "slug": "pwn-stack-canary-notes",
    "title": "Canary Blueprint",
    "category": "pwn",
    "difficulty": "insane",
    "points": 500,
    "author_handle": "rop_mira",
    "prompt": "A hardened service prints a 4-word leak in little-endian 32-bit hex:\n\n`0x47414c46 0x706f727b 0x6168635f 0x7d36326e`\n\nDecode each 32-bit little-endian integer as 4 ASCII characters and concatenate them.",
    "connection_info": "nc pwn.flagforge.local 31337",
    "flag": "FLAG{rop_chan26}",
    "hintTitle": "Endianness matters",
    "hintBody": "`0x47414c46` in little-endian byte order is `46 4C 41 47` = `FLAG`."
  }
]');
