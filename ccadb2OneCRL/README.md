# ccadb2OneCRL

### Execution Flow

1. Authentication for Kinto Staging and Kinto Production is attempted. If authentication fails for either-or-both, exit.
2. If Kinto Staging is in the `in-review` state then a comment is posted to Bugzilla for the issues that are still open. Exit.
3. Compute all entries that are within the CCADB that are not within either Kinto Staging nor Kinto Production, skipping certificates that expired more than 30 days ago.
4. Compute all entries that are within Kinto Staging or Kinto Production and that have expired (see [Expired entries](#expired-entries)). If no entries were found in this step or the previous one, exit.
5. The following transaction is built and executed

```go
transaction.Start().
    // Push the candidate changes to staging. 
    Then(u.PushToStaging()).
    // Remove the expired entries from staging.
    Then(u.RemoveFromStaging()).
    // Open a Bugzilla ticket with information about the above changes.
    Then(u.OpenBug()).
    // Update the records from PushToStaging to hold the Bugzilla IF just generated.
    Then(u.UpdateRecordsWithBugID()).
    // Put Kinto Staging into review.
    Then(u.PutStagingIntoReview()).
    // Push the candidate changes to production. Accepting these changes remains a manual step.
    Then(u.PushToProduction()).
    // Remove the expired entries from production.
    Then(u.RemoveFromProduction()).
    // Put Kinto Production into review.
    Then(u.PutProductionIntoReview()).
```

Each step in the transaction holds a rollback procedure in the event of a downstream failure. For example, if putting staging into review fails, then Bugzilla ticket will be closed as `INVALID` with a stacktrace attached and all entries that were pushed to staging will be deleted.

### Expired entries

An issuer-serial entry is removed once every known certificate with the same issuer and serial number expired more than 30 days ago (`prune.GracePeriod`). Removed entries are listed in an `OneCRLRemovals.txt` attachment on the bug.

The known certificates are those in the CCADB report of revoked intermediates, which includes certificates that have expired, and those in [`prune/supplemental.json`](prune/supplemental.json), which is compiled into the binary.

An issuer-serial entry that does not match a known certificate will not be removed automatically. Neither will a subject-pubKeyHash entry.

#### `prune/supplemental.json`

This file lists issuer:serial entries in OneCRL that the CCADB report of revoked intermediates does not cover, together with the certificates they revoke. Most of them are entries for end-entity certificates. As of 2026-11-04 it has 166 entries:

* 154 with a `certificate` found on [crt.sh](https://crt.sh) by issuer and serial number (`source` is `crt.sh`, with a `crtsh_id`).
* 12 with a `certificate` from the CCADB's other reports, which list certificates that are not revoked and drop them once they expire (`source` is `ccadb`).

Each entry has the record's `issuerName` and `serialNumber` (record IDs differ between Kinto Staging and Kinto Production), the decoded `issuer` and hex `serial`, the `bug` that added it, and the `certificate` (required).

To update the file, run the following from the root of the repository:

```sh
go run ./ccadb2OneCRL/updateSupplemental [-dry-run]
```

It removes the entries that are no longer in OneCRL, and adds an entry for each issuer:serial entry in OneCRL that neither the CCADB report of revoked intermediates nor the file covers, looking up its certificate in the CCADB's reports of intermediates and included roots and then in [crt.sh](https://crt.sh)'s public PostgreSQL database. It lists the entries whose certificate it cannot find. Run it after entries are added to OneCRL other than by ccadb2OneCRL, and after ccadb2OneCRL removes entries.

Entries whose certificate is known to neither the CCADB nor crt.sh are not listed, and so are never removed automatically. As of 2026-11-04 there are 61 of them, added by bugs [1267648](https://bugzilla.mozilla.org/show_bug.cgi?id=1267648) (54), [1155145](https://bugzilla.mozilla.org/show_bug.cgi?id=1155145) (5), [1181126](https://bugzilla.mozilla.org/show_bug.cgi?id=1181126) (1), and [1484798](https://bugzilla.mozilla.org/show_bug.cgi?id=1484798) (1).

### CRLSet check

After each update, the tool checks whether Chrome's [CRLSet](https://www.chromium.org/Home/chromium-security/crlsets/) revokes any intermediate certificates that are neither in OneCRL nor staged for it. It runs even if the update fails or stops early because a change is in review.

The check compares the current CRLSet with the records in the production collection that changes are staged in (`ONECRL_PRODUCTION_BUCKET`). Records that are awaiting review, including any that this run just staged, therefore count as being in OneCRL. In a dry run, so do the records that a real run would have added. Every run reports every certificate that it finds, so a certificate is reported until it is added to OneCRL or, if it does not belong in OneCRL, its CCADB OneCRL status is set to "Not Applicable".

An entry in the CRLSet is reported if it is neither in OneCRL nor staged for it, and it is one of the following. Each group has its own Slack message, written to a file in `CRLSET_REPORT_DIR`. A message lists at most 20 certificates, most recently revoked (according to the CCADB) first, and the log lists them all:

* `revoked-only-in-crlset.txt`: The CCADB does not record the certificate as revoked (`not-revoked-in-ccadb`), or does not have it at all, although it was issued by an included root (`not-disclosed-to-ccadb`). This tool starts from the CCADB, so it won't add these to OneCRL.
* `revoked-in-ccadb.txt`: The CCADB records the certificate as revoked (`not-in-onecrl`), but this tool has not staged it. This tool only stages certificates whose CCADB OneCRL status is "Ready to Add", and it stages nothing while a previous change is in review. Certificates whose CCADB OneCRL status is "Not Applicable" are not reported.

Certificates that can't issue TLS server certificates are ignored: those with an extended key usage extension that doesn't include serverAuth (like Firefox, the check doesn't treat anyExtendedKeyUsage as a wildcard), and those issued by such a certificate. Revocations of certificates that were issued by an intermediate and that the CCADB doesn't have are ignored too, as these are almost all end-entity certificates. So are expired certificates, which can't be used, and whose entries this tool removes from OneCRL.

Chrome revokes some intermediates by blocking their public key (the header's `BlockedSPKIs`) rather than by listing their serial numbers. For each blocked key, the check looks at every certificate in the CCADB that has that key, and reports those that OneCRL doesn't revoke, by the rules above. Keys that the CCADB has no certificate for can't be checked, because OneCRL needs a subject to block a key, and neither can the header's lists of interception keys. OneCRL entries that are not in the CRLSet are not reported.

If the check fails, it writes a message about the failure to `crlset-check-failed.txt` instead. A failure of the check does not change the tool's exit status. Each run removes the messages left by the previous one. If `CRLSET_REPORT_DIR` is not set, the messages are logged instead. This tool does not post to Slack itself: the [ccadb2onecrl job](https://github.com/mozilla-services/cloudops-infra/tree/master/projects/ccadb2onecrl) in cloudops-infra posts the messages after each run.

### Sample Output

The following is a sample output to Bugzilla dev of a successful run:

https://bugzilla-dev.allizom.org/show_bug.cgi?id=1629310

The following is a sample output to Bugzilla dev when a mocked failure occurred while pushing to staging:

https://bugzilla-dev.allizom.org/show_bug.cgi?id=1629313

### Deployment
A convenience script, `deploy.sh`, has been provided for deployment that is portable to _most_ Linux systems. The script has a single dependency on the local `cron` system being configured to read from `/etc/cron.weekly/`.

### Testing
If you have Docker installed, then `go test .` will fire up a local Kinto instance that is used to simulate Kinto Staging/Production and uses Bugzilla's open development instance.

### Dry run

With `-dry-run`, the tool computes the entries that it would add to and remove from OneCRL, prints them to stdout as JSON, and stops without changing Kinto or Bugzilla. The `additions` and `removals` have the same contents as the `OneCRLAdditions.txt` and `OneCRLRemovals.txt` bug attachments, and `stagingDeletions` and `productionDeletions` count the records that would be deleted from each collection.

```bash
./ccadb2OneCRL -dry-run /opt/configDir/prod.env | jq '.removals | length'
```

A dry run does not need credentials, as Kinto allows anonymous reads of OneCRL. If authentication fails, it logs a warning and continues. If staging or production is in review, it logs the bugs that a real run would post reminders to. Logs go to stderr rather than to `LOG_DIR`.

### Configuration

This tool takes one optional flag, `-dry-run` (see [Dry run](#dry-run)), and one optional argument - a path to a configuration file. The flag must come before the path.

```bash
./ccadb2OneCRL /opt/configDir/prod.env
```

If no path is provided, then this tool defaults to looking for a `config.env` file within the same directory as the executable itself (which is NOT necessarily the callers present working directory).

For example:

```bash
# /
# ├── opt
#     ├── ccadb2onecrl
#     │   ├── ccadb2onecrl
#     │   └── config.env

$ /opt/ccadb2onecrl/ccadb2onecrl
```

...will run using the configuration found at `/opt/ccadb2onecrl/config.env`.

The following is a sample configuration file. Note that this sample still requires some fields to be filled it, notably the `TOKEN/API KEY` fields for Kinto staging/production as well as for Bugzilla.

```.env
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

# Base URL for Kinto production [default: "https://firefox.settings.services.mozilla.com/v1"]
#ONECRL_PRODUCTION="https://firefox.settings.services.mozilla.com/v1"

# User account for Kinto production. Requires OneCRLProductionPassword to be set. Mutually exclusive with OneCRLProductionToken.
#ONECRL_PRODUCTION_USER=

# User password for Kinto production. Requires OneCRLProductionUser to be set. Mutually exclusive with OneCRLProductionToken.
#ONECRL_PRODUCTION_PASSWORD=

# Auth token for Kinto production. Mutually exclusive with OneCRLProductionUser and OneCRLProductionPassword.
ONECRL_PRODUCTION_TOKEN=

# Target production bucket [default: "security-state"]
# Default is likely what you want as this is mostly configurable for testing purposes.
#ONECRL_PRODUCTION_BUCKET="security-state"

# Target production collection [default: "onecrl"]
# Default is likely what you want as this is mostly configurable for testing purposes.
#ONECRL_PRODUCTION_COLLECTION="onecrl"

# Base URL for Kinto staging [default: "https://remote-settings.allizom.org/v1"]
#ONECRL_STAGING="https://remote-settings.allizom.org/v1"

# User account for Kinto staging. Requires OneCRLStagingPassword to be set. Mutually exclusive with OneCRLStagingToken.
#ONECRL_STAGING_USER=

# User password for Kinto staging. Requires OneCRLStagingUser to be set. Mutually exclusive with OneCRLStagingToken.
#ONECRL_STAGING_PASSWORD=

# Auth token for Kinto staging. Mutually exclusive with OneCRLStagingUser and OneCRLStagingPassword.
ONECRL_STAGING_TOKEN=

# Target staging bucket [default: "security-state"].
# Default is likely what you want as this is mostly configurable for testing purposes.
# ONECRL_STAGING_BUCKET="security-state"

# Target staging collection [default: "onecrl"]
# Default is likely what you want as this is mostly configurable for testing purposes.
# ONECRL_STAGING_COLLECTION="onecrl"

# Base URL for Bugzilla [default: "https://bugzilla.mozilla.org"]
# BUGZILLA="https://bugzilla.mozilla.org"

# Mandatory API key for posting to Bugzilla. This key MUST have write permissions.
BUGZILLA_API_KEY=

# Optional. A comma separated list of of email accounts to put on CC for new bugs. If these accounts are not
# registered with the configured Bugzilla, then a runtime error will occur when creating new bugs.
# BUGZILLA_CC_ACCOUNTS="alice@secrets.org, eve@legit.ru"

# Target logging level for this tool.
#   Available: panic, fatal, error, warn, warning info, debug, trace
#   Default: info
#LOG_LEVEL="info"

# Target directory for logs [default: stdout/stderr]
# Each run of the tool will be logged to the timestamp of when it was ran.
LOG_DIR=/opt/ccadb2onecrl/logs

# Directory to write Slack messages about the CRLSet check to [default: log them]
#CRLSET_REPORT_DIR=/opt/ccadb2onecrl/crlset-reports

# Check this "crl-set" file rather than fetching the CRLSet from Google.
#CRLSET_FILE=

```
