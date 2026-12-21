<!-- SPDX-License-Identifier: MIT -->
# Changes to the embedded doctest

`doctest.h` is the upstream header as released, but for the changes below. Each one is also marked
`lantern patch` in the file.

- `String::operator+=`: the tail is copied through the new buffer (`temp`), where upstream writes
  through `data.ptr` right after `data.ptr = temp`. Same behaviour; CodeQL read the union member as
  the freed buffer (`cpp/use-after-free`). The header is read by the analysis whenever a test includes
  it, so excluding the folder (`paths-ignore`) does not hide it.
