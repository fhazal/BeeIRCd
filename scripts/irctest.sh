#!/usr/bin/env bash
# Runs the independent irctest conformance suite against a throwaway
# BeeIRCd, on a test machine, inside a disposable container.
#
#   scripts/irctest.sh <beeircd linux binary> [extra pytest args]
#
# Needs /opt/beeircd-irctest/irctest (git clone of progval/irctest, pinned
# below). The container has no network except its own loopback, so the
# running test server is never touched; every BeeIRCd it starts lives in
# irctest's temp directory and is removed afterwards.
set -euo pipefail

BIN=${1:?usage: irctest.sh <beeircd binary> [pytest args]}
shift || true
ROOT=/opt/beeircd-irctest
IRCTEST=$ROOT/irctest
PIN=7d5d761b7b67f9031daf7784e743d630def22a96 # irctest main, 31 Oct 2026
HERE=$(cd "$(dirname "$0")/.." && pwd)

git -C "$IRCTEST" checkout -q "$PIN"
cp "$HERE/tools/irctest/beeircd.py" "$IRCTEST/irctest/controllers/beeircd.py"
mkdir -p "$ROOT/bin" "$ROOT/results"
install -m 0755 "$BIN" "$ROOT/bin/beeircd"

# Python deps are installed once into a cached image.
if ! docker image inspect beeircd-irctest:py >/dev/null 2>&1; then
	docker build -q -t beeircd-irctest:py - <<'EOF'
FROM python:3.12-slim
RUN pip install --no-cache-dir "pytest!=9.0.0" pytest-timeout filelock ecdsa websockets
EOF
fi

MARKERS='not implementation-specific and not deprecated'

# Known differences, on purpose or limits of this test setup. Left out so
# that any failure in the summary is a new one. Each line says why.
T=irctest/server_tests
KNOWN=(
	# Private history keeps only talks where both people are logged in
	# (privacy); these tests also expect talks with a guest, or with yourself.
	"$T/chathistory.py::ChathistoryTestCase::testMessagesToSelf"
	"$T/chathistory.py::ChathistoryTestCase::testChathistoryDMs"
	"$T/chathistory.py::ChathistoryTestCase::testChathistoryTargets"
	"$T/chathistory.py::ChathistoryTestCase::testChathistoryTargetsExcludesUpdatedTargets"
	# Accounts are made with NickServ, not the draft REGISTER command.
	"$T/account_registration.py::RegisterBeforeConnectTestCase::testBeforeConnect"
	"$T/account_registration.py::RegisterEmailVerifiedBeforeConnectTestCase::testBeforeConnect"
	"$T/account_registration.py::RegisterEmailVerifiedAfterConnectTestCase::testAfterConnect"
	"$T/account_registration.py::RegisterNoLandGrabsTestCase::testBeforeConnect"
	# Need Ergo-style always-on clients / several sessions on one nick (a
	# bouncer feature BeeIRCd doesn't have).
	"$T/read_marker.py::ReadMarkerServiceTestCase::testReadMarkerPersistsAcrossReconnect"
	"$T/read_marker.py::ReadMarkerServiceTestCase::testReadMarkerPropagatedToOtherSessions"
	# Services are built in, so LINKS never shows the separate services
	# server this test waits for.
	"$T/links.py::ServicesLinksTestCase::testLinksWithServices"
	# Need the faketime tool, which the test container doesn't have.
	"$T/list.py::FaketimeListTestCase::testListCreationTime"
	"$T/list.py::FaketimeListTestCase::testListTopicTime"
	# Like UnrealIRCd: opers see extra 320 lines (security groups, reputation).
	"$T/whois.py::WhoisTestCase::testWhoisNumerics[oper]"
	"$T/whois.py::ServicesWhoisTestCase::testWhoisNumerics[oper]"
	# WHO * also lists the services bots (visible users), like UnrealIRCd with Anope.
	"$T/who.py::WhoTestCase::testWhoStar"
	# SASL after login answers 907 (already authenticated), which the spec allows.
	"$T/sasl.py::SaslTestCase::testPlainReAuthenticate"
	"$T/sasl.py::SaslTestCase::testPlainPostRegistrationAndReAuthenticate"
)
DESELECT=()
for k in "${KNOWN[@]}"; do DESELECT+=(--deselect "$k"); done
docker run --rm --network none \
	-v "$IRCTEST:/irctest" -v "$ROOT/bin:/opt/bee" -v "$ROOT/results:/results" \
	-w /irctest -e PATH=/opt/bee:/usr/local/bin:/usr/bin:/bin \
	beeircd-irctest:py \
	python -m pytest -p no:cacheprovider --controller=irctest.controllers.beeircd \
	-m "$MARKERS" -v --timeout=60 -rfEs --junitxml=/results/junit.xml "${DESELECT[@]}" "$@" irctest/server_tests/ \
	| tee "$ROOT/results/summary.txt"
