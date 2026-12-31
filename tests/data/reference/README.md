# The tables that nodes check themselves against

From [Bitcoin Core](https://github.com/bitcoin/bitcoin), at commit `f0de87f` (version 32.1). Values alone are taken from its tests, no code: the arguments, and the answer each must have.

| File | Source | SHA-256 |
| --- | --- | --- |
| `base58_encode_decode.json` | `src/test/data/base58_encode_decode.json`, unchanged | `20d51011f49339714c28b9244cc5238f4c78bb9206dc8fc61500aed6fc2682ca` |
| `bech32.json` | the values written in `src/test/bech32_tests.cpp` | `eea515b8fe8d9d98c8582b4912532f5c009cd7d159042648bb2282356489c55e` |
| `hashes.json` | the values written in `src/test/crypto_tests.cpp` | `5d944f997c76f3ef94ddb073be239bfa326802a04112a512358421b6b2b764b6` |
| `key_io_invalid.json` | `src/test/data/key_io_invalid.json`, unchanged | `c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d` |
| `key_io_valid.json` | `src/test/data/key_io_valid.json`, unchanged | `90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe` |

They are under the MIT license:

> The MIT License (MIT)
> 
> Copyright (c) 2009-2026 The Bitcoin Core developers Copyright (c) 2009-2026 Bitcoin Developers
> 
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
> 
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
> 
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
