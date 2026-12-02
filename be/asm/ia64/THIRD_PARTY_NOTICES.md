# Third-party source notice

Neutral bundle-layout facts were independently derived from Intel Corporation's public *Intel
Itanium Architecture Software Developer's Manual, Volume 3*, Revision 2.3 (May 2010), document
323207. Copyright in that manual remains with Intel Corporation; the manual is not redistributed in
this crate.

The implementation retains only independently expressible interoperability facts: the 128-bit
bundle width, five-bit template, and three 41-bit slot widths/order. The Rust code, documentation,
and tests are first-party Stratum work licensed Apache-2.0 OR MIT.
