resource lab0 {
 options {
    auto-promote no;
    quorum majority;
    quorum-minimum-redundancy 1;
    on-no-quorum io-error;
    on-no-data-accessible io-error;
 }
 net { protocol C; allow-two-primaries no; }
 on drbd1 { node-id 0; address 10.99.0.11:7790; device minor 100; disk /dev/drbdlab/lab0; meta-disk internal; }
 on drbd2 { node-id 1; address 10.99.0.12:7790; device minor 100; disk /dev/drbdlab/lab0; meta-disk internal; }
 on drbd3 { node-id 2; address 10.99.0.13:7790; device minor 100; disk none; }
 connection-mesh { hosts drbd1 drbd2 drbd3; }
}
