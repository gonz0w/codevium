# Quota service

This separate Go module exposes a local HTTP API for account quotas. Standard
and bulk requests initially use the same quota. The two pilot tasks introduce
a distinct bulk quota and cache previously computed limits.
