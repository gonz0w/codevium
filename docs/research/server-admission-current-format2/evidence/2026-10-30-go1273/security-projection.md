# Advisory capture representation

The original Go 1.27.3 official scanner streams and reports remain retained in
the maintenance evidence. These public streams preserve every config, SBOM,
finding and error object with its captured object bytes unchanged; unrelated
advisory bodies and progress events are omitted. Both complete captures have
zero findings and errors. Input metadata binds the complete capture hash and
projected stream/report hashes. No scanner rule or finding is suppressed.

The PostgreSQL plan audit represents public runtime paths/checksums as a record
list. Reconstructing the original map and canonical JSON reproduces the exact
reviewed plan hash. The execution result, bundle, combined descriptor, caller
and independent restore postflight are exact public-safe copies. The combined
descriptor retains its pre-execution PENDING wording; the separate execution
receipt records the actual result. postflight.stdout derives storage extrema
from retained observations and private dump size/hash and permission metadata
without reading credential, key, environment, database or dump contents (the
dump was hashed only). It uses the independent receipt for process/listener
absence and makes no new live inspection claim.

The 1,028-entry executed source audit represents paths/checksums as a record
list. Reconstructing its original sorted JSON map reproduces the exact b71
source-manifest checksum. It identifies the tree checked before and
after execution. Later checker, checker-test, README and new-evidence changes
were not executed as a new full source tree. Historical Go 1.27.2 evidence and
its failed advisory reports remain byte-for-byte intact in the adjacent dated
directory. Current-source native read/resource acceptance remains separate.
