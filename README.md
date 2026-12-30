# verdifax-sdk-go

The official Go SDK for the [Verdifax](https://verdifax.com)
orchestrator REST API.

## Install

```bash
go get github.com/Verdifax/verdifax-sdk-go
```

## Quickstart

On a trial key, register a request key first and give the client that key: see [Request signing](#request-signing). Without it, a trial key refuses the run.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    "github.com/Verdifax/verdifax-sdk-go"
)

func main() {
    client, err := verdifax.NewClient(verdifax.Config{
        BaseURL: "https://api.verdifax.com",
        APIKey:  os.Getenv("VERDIFAX_API_KEY"),
    })
    if err != nil {
        log.Fatal(err)
    }

    // Attest a decision through the pipeline.
    run, err := client.Execute(context.Background(), &verdifax.ExecuteRequest{
        ProgramID:          "1111111111111111111111111111111111111111111111111111111111111111",
        RouteID:            "demo-attestation",
        RegistryRecordHash: "2222222222222222222222222222222222222222222222222222222222222222",
        PayloadText:        "first attestation",
    })
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Sealed run %d, manifest hash %s\n",
        run.RunID, run.Manifest.ManifestHash)

    // Verify the seal recomputes correctly.
    v, err := client.VerifyRun(context.Background(), run.RunID)
    if err != nil {
        log.Fatal(err)
    }
    if v.Verified {
        fmt.Println("✓ Manifest hash recomputes.")
    }
}
```

## What this SDK covers

| Method | Endpoint | Auth |
| --- | --- | --- |
| `Health(ctx)` | `GET /health` | none |
| `Version(ctx)` | `GET /version` | none |
| `GetOpenAPI(ctx)` | `GET /openapi.json` | none |
| `GetStats(ctx)` | `GET /stats` | required |
| `GetAllowedTools(ctx)` | `GET /stats`, its `X-Verdifax-Allowed-Tools` header: the key's tool allowlist, or nil when none was set | required |
| `Execute(ctx, req)` | `POST /execute` | required |
| `Attest(ctx, req)` | `POST /execute` | required |
| `AttestClaudeResponse(ctx, ...)` | `POST /execute` | required |
| `AttestOpenAIResponse(ctx, ...)` | `POST /execute` | required |
| `job.Step(ctx, stepID, req, opts...)` | `POST /execute` | required |
| `ExecuteBatch(ctx, runs)` | `POST /execute/batch` | required |
| `VerifyDeterminism(ctx, req)` | `POST /execute/verify-determinism` | required |
| `GetRun(ctx, id)` | `GET /runs/{id}` | required |
| `VerifyRun(ctx, id)` | `GET /runs/{id}/verify` | required |
| `ListRuns(ctx, params)` | `GET /runs`. A value the server cannot read is a 400 `*APIError` unless `Lenient` is set; `SearchRunsParams`, `ListAttestationsParams` and `ListAccountRuns` take `Lenient` too | required |
| `SearchRuns(ctx, params)` | `GET /runs/search` | required |
| `ListRunsPage(ctx, params)`, `SearchRunsPage(ctx, params)` | The same pages as a `*RunsPage`, whose `Total` is nil when the answer carries no total; `ListRuns` and `SearchRuns` return 0 then | required |
| `ExportRuns(ctx, params)` | `GET /runs/export` | required |
| `ExportRunsCSV(ctx, params)` | `GET /runs/export?format=csv` | required |
| `GetRunArtifacts(ctx, id)` | `GET /runs/{id}/artifacts` | required |
| `GetRunReport(ctx, id)` | `GET /runs/{id}/report` | required |
| `DownloadAuditPDF(ctx, id, format, w)` | `GET /runs/{id}/report.pdf` | required |
| `DownloadAuditPDFWithAnswer(ctx, id, format, aiOutputText, w)` | `POST /runs/{id}/report.pdf`: prints the AI's answer when its SHA-256 is the sealed hash | required |
| `DownloadPublicAuditPDF(ctx, token, format, aiOutputText, w)` | `GET` or `POST /public/runs/{token}/report.pdf` | none |
| `DownloadAuditPDFWithOptions(ctx, id, format, opts, w)`, `DownloadPublicAuditPDFWithOptions(ctx, token, format, opts, w)` | The same routes with `AuditPDFOptions{AiOutputText, Fallback}`. An unknown format is a 400 `*APIError` unless `Fallback` is `FallbackComprehensive` | required / none |
| `GetAllowToken(ctx, id)` | `GET /runs/{id}/allow-token` | required |
| `GetDenyReceipt(ctx, id)` | `GET /runs/{id}/deny-receipt` | required |
| `GetCCVHaltReceipt(ctx, id)` | `GET /runs/{id}/ccv-halt-receipt` | required |
| `GetMACCHaltReceipt(ctx, id)` | `GET /runs/{id}/macc-halt-receipt` | required |
| `GetAivpT4HaltReceipt(ctx, id)` | `GET /runs/{id}/aivp-t4-halt-receipt` | required |
| `GetAttestationGapReceipt(ctx, id)` | `GET /runs/{id}/attestation-gap-receipt` | required |
| `GetCESAuditRecord(ctx, id)` | `GET /runs/{id}/ces-audit-record` | required |
| `ListDeletionReceipts(ctx, id)` | `GET /runs/{id}/deletion-receipts` | required |
| `ListAttestations(ctx, params)` | `GET /attestations` | required |
| `GetAttestation(ctx, id)` | `GET /attestations/{id}` | required |
| `GetPublicBundle(ctx, id)` | `GET /runs/{id}/bundle.json` | none |
| `GetPublicBundleByToken(ctx, token)` | `GET /public/runs/{token}/bundle.json` | none |
| `GetPublicSignOff(ctx, id)` | `GET /runs/{id}/signoff.json`: the sign-off a published run's audit report prints, and its job's decision in force | none |
| `GetPublicSignOffByToken(ctx, token)` | `GET /public/runs/{token}/signoff.json` | none |
| `DCAEVerify(ctx, bundle)` | `POST /dcae/verify` | none |
| `UploadPolicy(ctx, document)` | `POST /policies` | required |
| `ListPolicies(ctx)` | `GET /policies` | required |
| `GetPolicy(ctx, documentHash)` | `GET /policies/{document_hash}` | required |
| `TestPolicy(ctx, req)` | `POST /policies/test` | required |
| `GetPolicyHistory(ctx)` | `GET /policies/history` | required |
| `ActivatePolicy(ctx, documentHash)` | `GET /policies`, then `POST /policies/{document_hash}/activate` | required |
| `RegisterRequestKey(ctx)` | `POST /keys/request-key` | required |
| `RotateRequestKey(ctx, newKey)` | `POST /keys/request-key` | required |
| `ClearRequestKey(ctx)` | `DELETE /keys/request-key` | required |
| `GetAccount(ctx)` | `GET /account` | owner |
| `CreateAccountKey(ctx, req)` | `POST /account/keys`, with an optional tool allowlist | owner |
| `StopAccount(ctx, opts)` | `GET /account` and `GET /account/keys` unless `opts` gives them, then `POST /account/stop`, signed unless `Unsigned` | owner, or a member key granted `account_stop` (unsigned) |
| `ResumeAccount(ctx, opts)` | `GET /account`, `GET /account/keys` and `GET /account/stop` unless `opts` gives them, then `POST /account/resume`, signed | owner |
| `GetAccountStop(ctx)` | `GET /account/stop` | owner |
| `CreateSummary(ctx, from, to)` | `POST /account/summaries`: seals a period summary, or returns the one already sealed for that period over that feed | owner |
| `ListSummaries(ctx, limit)` | `GET /account/summaries` | owner |
| `GetSummary(ctx, id)` | `GET /account/summaries/{id}`: the summary as the server stored and anchored it | owner |
| `GetSummaryHead(ctx, id)` | `GET /account/summaries/{id}/head`: the feed-head statement the summary counted up to | owner |
| `DownloadSummaryReport(ctx, id, w)` | `GET /account/summaries/{id}/report.pdf` | owner |
| `GetResponseTimes(ctx, from, to, opts)` | `GET /account/signoffs/response-times` | owner |
| `ListAccountKeys(ctx)` | `GET /account/keys` | owner |
| `RevokeAccountKey(ctx, id)` | `DELETE /account/keys/{id}` | owner |
| `RegisterAccountRequestKey(ctx)` | `POST /account/request-key` | owner |
| `RotateAccountRequestKey(ctx, newKey)` | `POST /account/request-key` | owner |
| `ClearAccountRequestKey(ctx)` | `DELETE /account/request-key` | owner |
| `ListAccountRuns(ctx, params)` | `GET /account/runs` | owner |
| `ListAccountRunsPage(ctx, params)` | The same page as a `*RunsPage`, whose `Total` is nil when the answer carries no total | owner |
| `ExportAccountRuns(ctx, params)` | `GET /account/runs/export` | owner |
| `ExportAccountRunsCSV(ctx, params)` | `GET /account/runs/export?format=csv` | owner |
| `UploadAccountPolicy(ctx, document)` | `POST /account/policies` | owner |
| `ListAccountPolicies(ctx)` | `GET /account/policies` | owner |
| `GetAccountPolicy(ctx, documentHash)` | `GET /account/policies/{document_hash}` | owner |
| `TestAccountPolicy(ctx, req)` | `POST /account/policies/test` | owner |
| `GetAccountPolicyHistory(ctx)` | `GET /account/policies/history` | owner |
| `ActivateAccountPolicy(ctx, documentHash)` | `GET /account/policies`, then `POST /account/policies/{document_hash}/activate` | owner |
| `SetAccountSetting(ctx, setting, value, opts)` | `GET /account` unless `opts` gives the account, then `PUT /account/settings/{setting}`, signed | owner |
| `DeleteRun(ctx, id, recordHash, opts)` | `GET /account` unless `opts` gives the account, then `POST /account/runs/{id}/delete`, signed | owner |
| `RegisterApprover(ctx, req)` | `POST /account/approvers` | owner |
| `ListApprovers(ctx)` | `GET /account/approvers` | owner |
| `RevokeApprover(ctx, id)` | `DELETE /account/approvers/{id}` | owner |
| `GetNewestSignOff(ctx, opts)` | `GET /signoffs/newest`, or with `AsOwner` `GET /account/signoffs/newest` | required, or owner |
| `SignOff(ctx, target, decision, approverKey, opts)` | `GET /signoffs/newest`, then `POST /signoffs`; with `AsOwner` the `/account/signoffs` routes | required, or owner |
| `GetSignOffs(ctx, runID, opts)` | `GET /runs/{id}/signoffs`, or with `AsOwner` `GET /account/runs/{id}/signoffs` | required, or owner |
| `GetSignOffHistory(ctx)` | `GET /account/signoffs/history` | owner |
| `GetSignals(ctx, opts)` | `GET /signals`, or with `AsOwner` `GET /account/signals` | feed key, or owner |
| `FollowSignals(ctx, after, opts, fn)` | `GET /signals` page after page, or with `AsOwner` `GET /account/signals` | feed key, or owner |
| `CreateFeedKey(ctx, name, expiresAt)` | `POST /account/feed-keys` | owner |
| `RevokeFeedKey(ctx, id)` | `DELETE /account/feed-keys/{id}` | owner |
| `CreateWebhook(ctx, url, types, opts)` | `POST /account/webhooks` | owner, signed by its request key |
| `ListWebhooks(ctx)` | `GET /account/webhooks` | owner |
| `DeleteWebhook(ctx, id, opts)` | `DELETE /account/webhooks/{id}` | owner, signed by its request key |
| `ListWebhookDeliveries(ctx, id, limit)` | `GET /account/webhooks/{id}/deliveries` | owner |
| `GetFailureReceipt(ctx, id)` | `GET /runs/{id}/failure-receipt` | required |
| `AdminCreateKey(ctx, name, opts...)` | `POST /admin/keys` | admin |
| `AdminListKeys(ctx)` | `GET /admin/keys` | admin |
| `AdminRevokeKey(ctx, id)` | `DELETE /admin/keys/{id}` | admin |
| `AdminClearRequestKey(ctx, id)` | `DELETE /admin/keys/{id}/request-key` | admin |
| `AdminErase(ctx, req)` | `POST /admin/erase` | admin |
| `AdminCreateAccount(ctx, req)` | `POST /admin/accounts` | admin |
| `AdminListAccounts(ctx)` | `GET /admin/accounts` | admin |
| `AdminDeleteRun(ctx, id)` | `POST /admin/runs/{id}/delete`, refused while the owner blocks Verdifax deletion | admin |
| `AdminReplaceOwnerKey(ctx, accountID)` | `POST /admin/accounts/{id}/owner-key/replace`, refused while the owner blocks replacement | admin |
| `AdminStopAccount(ctx, accountID, opts)` | `POST /admin/accounts/{id}/stop`: Verdifax's own stop, refused while the owner blocks Verdifax stops | admin |
| `AdminResumeAccount(ctx, accountID, opts)` | `POST /admin/accounts/{id}/resume`: lifts Verdifax's own stop only | admin |

"owner" means the account's owner key. See [Accounts](#accounts). A feed key reads the signal feed and nothing else. See [Signal feed](#signal-feed).

`client.Job(jobID)` makes no request either. It returns the `Job` that `Step` runs on.

These functions make no request: `CaptureEnvironment`, `FormatProviderPayload`, `FormatProviderPayloadBytes`, `SignRequest`, `RequestKeyRegistrationBody`, `RequestSignaturePreimage`, `PolicyActivationPreimage`, `PolicyActivationApproval`, `OwnerChangePreimage`, `OwnerChangePreimageChecked`, `SignOffPreimage`, `SignOffPreimageChecked`, `ApproverKeyProof`, `SignalEventHash`, `SignalEventHashChecked`, `VerifyWebhook`, `WebhookValue`, `GenerateRequestKey`, `ValidateHex64`, `ValidateRouteID`, `DSEDispatchHash`, `DCAEClosureHash` and `CRESReceiptHash`. `RunStatuses` lists every run status the server uses. `OwnerChangePreimage`, `SignOffPreimage` and `SignalEventHash` make no checks; their `Checked` forms return the same bytes or hash, or an error for the input the Python, Node and R SDKs refuse, such as a zero byte in a field.

`GetRunArtifacts`, `GetPublicBundle`, `GetPublicBundleByToken`, `GetPolicyHistory`, `GetSignOffHistory` and `GetFailureReceipt` return the exact JSON bytes the server sent, so you can save them and check them with `verdifax-verify`.

## Versioning

From 1.0, a breaking change needs a new major version.

## Settings

`NewClient` takes a `Config`. `FromEnv()` reads the same settings from the environment. `FromEnv(override)` takes one `Config` whose set fields beat the environment, as Python's `from_env` arguments do.

| Setting | Config field | Environment variable | Default |
| --- | --- | --- | --- |
| Base URL | `BaseURL` | `VERDIFAX_BASE_URL`, then `VERDIFAX_API_URL` | `https://api.verdifax.com` |
| API key | `APIKey` | `VERDIFAX_API_KEY` | none |
| Timeout | `Timeout` | `VERDIFAX_TIMEOUT_MS` | 90 seconds |
| User agent | `UserAgent` | `VERDIFAX_USER_AGENT` | `verdifax-sdk-go/<version>` |
| Retries | `MaxRetries` | `VERDIFAX_MAX_RETRIES` | 3 |
| First retry delay | `RetryBaseDelay` | none | 200 ms |

`Config.Timeout` covers every try of a request, retries and the pauses between them included. The Python, Node and R SDKs give each try its own timeout.

GET, HEAD and OPTIONS requests are retried after a network failure or an HTTP 429, 502, 503 or 504, with exponential backoff and full jitter. An answer with a `Retry-After` header of whole seconds is never retried sooner: the next try waits at least that long, and when it is more than 60 seconds, or would pass the call's deadline, the answer is returned at once. When every try is spent, the last answer comes back as an `*APIError` with its status and message. `NewClient` refuses a negative `RetryBaseDelay`. POST is never retried. In `Config`, set `MaxRetries` to a negative number to turn retries off; `VERDIFAX_MAX_RETRIES=0` also turns them off. A caller-supplied `HTTPClient` is used as it is, with no retries added.

## Batch runs

`ExecuteBatch` sends up to 1,000 runs in one request and refuses more before sending anything. A row that fails comes back in `Results` with `OK` false, so the call does not return an error for it.

```go
batch, err := client.ExecuteBatch(ctx, []verdifax.ExecuteRequest{
    {ProgramID: programID, RouteID: routeID, RegistryRecordHash: recordHash, PayloadText: "first"},
    {ProgramID: programID, RouteID: routeID, RegistryRecordHash: recordHash, PayloadText: "second"},
})
if err != nil {
    log.Fatal(err)
}
for _, row := range batch.Results {
    fmt.Println(row.Index, row.OK, row.RunID, row.Error)
}
```

`Config.Timeout` covers the whole batch, so raise it for a large one. A batch is one POST and it is never retried. After a timeout the server may have run some or all of the rows, so list your runs before you send them again.

## Evidence export

`ExportRuns` lists the runs the server holds for your key in a period, failures included, with up to 10,000 rows per export. `ExportRunsCSV` returns the same rows as raw CSV text.

```go
period := &verdifax.ExportRunsParams{From: "2026-11-01T00:00:00Z", To: "2026-12-01T00:00:00Z"}

evidence, err := client.ExportRuns(ctx, period)
if err != nil {
    log.Fatal(err)
}
fmt.Println(evidence.Total, evidence.Truncated, evidence.ByStatus)

export, err := client.ExportRunsCSV(ctx, period)
if err != nil {
    log.Fatal(err)
}
if export.Truncated {
    fmt.Printf("The CSV holds part of %d runs. Use a narrower period.\n", export.Total)
}
```

Set `JobID` on `ExportRunsParams` to export the runs of one job. New rows carry `AnchorSource`, `JobID` and `StepID`. Each row carries `APIKeyID`, the key that requested the run, which is the last CSV column, after `step_id`. Each `RunSummary` from `ListRuns`, `SearchRuns` and `ListAccountRuns` carries it too.

The export states what the server stored, not a verdict. A call that never reached Verdifax cannot appear in it. Both forms say when a period holds more rows than the export returned: check `Truncated`. `ExportRunsCSV` reads `Total` and `Truncated` from the `X-Verdifax-Total` and `X-Verdifax-Truncated` response headers, and returns an error if the server does not send them. In the CSV, a `route_id` that a spreadsheet could read as a formula gets a leading `'`.

## Jobs

A job is a map of sealed steps. Each step names the records it directly follows, so work can split into branches and join again, and a missing or swapped step is visible.

`client.Job` returns a `Job`, and `Step` takes everything `Attest` takes. This example runs one step, two after it, and a final step joining them:

```go
job, err := client.Job("loan-1")
if err != nil {
    log.Fatal(err)
}

step := func(text string) *verdifax.AttestRequest {
    return &verdifax.AttestRequest{ProgramID: programID, RouteID: routeID, RegistryRecordHash: recordHash, PayloadText: text}
}

if _, err := job.Step(ctx, "intake", step("application received")); err != nil {
    log.Fatal(err)
}
if _, err := job.Step(ctx, "credit", step("credit check"), verdifax.WithAfter("intake")); err != nil {
    log.Fatal(err)
}
if _, err := job.Step(ctx, "fraud", step("fraud check"), verdifax.WithAfter("intake")); err != nil {
    log.Fatal(err)
}
if _, err := job.Step(ctx, "decide", step("decision"), verdifax.WithAfter("credit", "fraud"), verdifax.WithFinal()); err != nil {
    log.Fatal(err)
}

fmt.Println(job.RecordHashes())
```

Without `WithAfter`, a step follows the step run just before it through this `Job`, and the first step follows nothing. `WithAfter()` with no names starts another root step, which follows nothing. Naming a step this `Job` has no record for is refused before anything is sent. `WithExternalPrevious` names records from another account by hash.

`RecordHashes` maps each step id to its record hash, refused and halted steps included. On a client with a `SigningKey`, `SignedRequests` maps each of those step ids to the exact text signed for it. When a step is refused or halted, `Step` records the receipt hash and the signed text from the error, then returns the same error `Attest` returns, with them in `APIError.RecordHash` and `APIError.SignedRequest`. A later step can name that step.

A step whose run failed (a 422 that carries no stored deny, halt or attestation-gap receipt, whatever stage it names) is not recorded: the server gives the step back, so send it again under the same step id. A step the account's program check refused is recorded as any refused step is. From verifier v0.52.0's server release on, it may also be sent again under the same step id, as long as no other step follows it; `Step` then records the later run under that step id, and `verdifax-verify --job` lists the refusal as a blocked attempt. From verifier v0.53.0's server release on, the server also seals the refusal's receipt hash in the later run's job block as `blocked_attempt_hash`, whether or not the later step named the refusal, so the refusal cannot be left out of the job: `verdifax-verify --job` fails a job folder that lacks it. Only the server states `blocked_attempt_hash`: a `JobLink` read from JSON that carries it is refused, and the server refuses a request that sends it. Use the latest release of `verdifax-verify`: v0.52.0 and earlier refuse a record that carries `blocked_attempt_hash`, and v0.51.0 and earlier fail a job folder that holds a refusal beside its later run.

A step that sealed nothing, such as a timeout or a 409, is not recorded and does not change the default `after`. If a successful response has no `record_hash`, `Step` uses its manifest hash. If it has neither, `Step` returns the response together with an error, so the map never silently gets a gap.

A job name or step name is 1 to 128 letters, digits, dots, underscores, colons or dashes, and the SDK refuses any other before sending.

To place a run in a job yourself, set `Job` to a `JobLink` on an `ExecuteRequest`, an `AttestRequest` or a batch row, or pass `verdifax.WithJob(link)` to a provider helper. The SDK sorts `PreviousRecordHashes` and `ExternalPrevious` and removes repeats. Decoding a `JobLink` from JSON refuses an unknown field, a null, a `final` that is not a boolean and a hash list that is not a list, so a typo cannot silently drop a link. `RecordHash` on the response and on each batch result is the hash to name in the next step. `VerifyDeterminism` runs twice, so the server refuses a job there.

A job map covers what was sent. It cannot show a step that was never sent.

## Policies

A policy is your own set of rules for the runs under your API key. You upload its exact text, try it on sample inputs, and then activate it. Each activation is a change record that names the change before it and is anchored on the public log, so the history of your policies can be checked.

Verdifax did not write, review or approve your policy. A pass means the rules ran, not that they are good rules.

```go
text, err := os.ReadFile("policy.json")
if err != nil {
    log.Fatal(err)
}

// Stores the exact text. Nothing changes until it is activated.
policy, err := client.UploadPolicy(ctx, string(text))
if err != nil {
    log.Fatal(err)
}

// Shows which rule would fire on sample inputs. It seals nothing.
trial, err := client.TestPolicy(ctx, &verdifax.PolicyTestRequest{
    DocumentHash: policy.DocumentHash,
    Inputs:       map[string]any{"subject_type": "user", "object_type": "transaction", "mfa_satisfied": false},
})
if err != nil {
    log.Fatal(err)
}
fmt.Println(trial.Outcome, trial.FiredRuleID, trial.ReasonCode)

// Puts it in force.
change, err := client.ActivatePolicy(ctx, policy.DocumentHash)
if err != nil {
    log.Fatal(err)
}
fmt.Println(change.Sequence, change.ActivationHash)

// A run declares what the rules read. The actor values need an attested actor.
run, err := client.Attest(ctx, &verdifax.AttestRequest{
    ProgramID:          programID,
    RouteID:            routeID,
    RegistryRecordHash: recordHash,
    PayloadText:        "transfer 500",
    AttestedContext:    map[string]any{"actor_id": "user-42"},
    PolicyContext: &verdifax.PolicyContext{
        ActorType:      "user",
        MFASatisfied:   true,
        ObjectType:     "transaction",
        Classification: "CONFIDENTIAL",
    },
    ExpectedPolicyHash: policy.PolicyHash,
})

// Rolling back is activating an earlier document.
if _, err := client.ActivatePolicy(ctx, earlierDocumentHash); err != nil {
    log.Fatal(err)
}

// Saves the history of changes, oldest first, for verdifax-verify --policy-history.
history, err := client.GetPolicyHistory(ctx)
if err != nil {
    log.Fatal(err)
}
if err := os.WriteFile("policy-history.json", history, 0o600); err != nil {
    log.Fatal(err)
}
```

Then run `verdifax-verify --policy-history policy-history.json` on the saved file. Save the bytes unchanged.

`UploadPolicy` sends the text exactly as given, because the server hashes those exact bytes as `DocumentHash`. It refuses an empty document and text that is not valid UTF-8, which could not be sent unchanged. `GetPolicy` returns the stored text in `Document` and refuses a hash that is not 64 lowercase hex characters. `TestPolicy` needs exactly one of `Document` and `DocumentHash`, and sends `Inputs` as given.

`ActivatePolicy` reads `ChainID` and `NewestActivationHash` with `GET /policies` and names that change. A client with a `SigningKey` also signs the change with it, which the server requires once a request key is registered. A client without one sends no signature. A rollback is one more change, so the change it undoes stays on the record. An HTTP 409 comes back as an `*APIError` with the server's message: the chain moved because another change came first, or the document is not yet effective. It is not retried. `PolicyActivationApproval` builds the same signature without sending it, and `PolicyActivationPreimage` returns the bytes it signs.

`PolicyContext` takes `ActorType` (`agent`, `user`, `service` or `system`), `MFASatisfied`, `SessionAgeSeconds` (not negative), `ObjectType` (`text`, `transaction`, `code`, `data`, `model` or `file`), `ObjectID` (at most 256 bytes), `Classification` (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`, `TOP_SECRET` or `TS_SCI`) and `DataQuality` (below). `ActorType`, `MFASatisfied` and `SessionAgeSeconds` describe the attested actor, so a run that sets one of them must also carry `AttestedContext` with the actor; `ObjectType`, `ObjectID` and `Classification` work without it. `ExpectedPolicyHash` names the policy hash the run expects: when another policy is active, the server refuses the run with HTTP 409. The SDK refuses a value outside these before sending, on `Execute`, `Attest`, each batch row, `VerifyDeterminism`, `Job.Step` and the provider helpers. Decoding a `PolicyContext` from JSON refuses an unknown field, a null and a value of the wrong type, so a misspelt field is never dropped. On a client with a `SigningKey`, both fields are inside `signed_request`.

`PolicyContext.DataQuality` is your declaration about the data the decision used: `Source` (at most 200 bytes), `AsOf` (a time such as `2026-11-11T09:00:00Z` or `2026-11-11T09:00:00+05:30`) and up to 50 `Checks`, each a distinct `Name` of at most 100 bytes and a `Result` of `pass`, `fail` or `warn`. It needs no attested actor. It is sealed with the other values, a policy's `data_quality` condition can require and test it, and Verdifax judges none of it. The SDK refuses a declaration the server would refuse before sending.

`PolicyContext.DataUse` is your declaration of the data use the decision rests on, in your own short codes: `Purpose` and `Basis` (required), up to 20 distinct `Categories`, and an optional `Reference`. A code is 1 to 64 lowercase letters, digits, dots, underscores, colons and hyphens, starting with a letter or digit, so no space or `@` can be written in one. `Reference` is only ever a keyed digest you compute on your own machine: `HMACSHA256Reference(key, id)` returns `hmac-sha256:` and the HMAC-SHA256 of the identifier under your key of at least 32 bytes, so the identifier itself, such as a contract or consent number, is never sent. Verdifax seals the declaration as made, in the policy inputs and in the record's or receipt's own `data_use` field, and a policy's `data_use` condition can test it; Verdifax does not check it. `ValidateDataUse` applies the server's checks, and the SDK refuses a declaration the server would refuse before sending. The shared vector `testdata/sdk-data-use-vector.json` fixes them for all four SDKs. A record carrying it needs the `verdifax-verify` release that reads it, named in the verifier's release notes, and the server accepts it only while its round 64 release setting is on.

`AttestedContext` may carry `client_name` and `client_version`, the AI assistant's own declared name and version, as an MCP client gives them: each at most 128 bytes of printable ASCII with no leading or trailing space, checked before sending. They are sealed as declared, not verified, and a policy's setup watch can read them.

A policy judges what you declared. It cannot show the declared facts are true.

A refusal stops the action only if your system waits for the answer.

## Accounts

An account is a company. Every API key belongs to one account for life. The account's owner key manages the account: it creates and revokes member keys, sets the account policy and reads the runs of every key in the account. An owner key cannot run anything: the server refuses it with HTTP 403 on every route outside `/account` that takes an API key, which comes back as an `*APIError`. Member keys are the keys that run. On a trial account, a member key needs a request key before it can run, as every trial key does.

```go
// An admin creates the account and its first owner key. The secret is shown once.
created, err := admin.AdminCreateAccount(ctx, &verdifax.AdminCreateAccountRequest{Name: "Acme", Tier: "production"})
if err != nil {
    log.Fatal(err)
}
fmt.Println(created.Account.AccountID, created.OwnerKey.Secret)

// The owner signs every change to the account policy, so it needs a request key.
_, ownerSigningKey, err := verdifax.GenerateRequestKey()
if err != nil {
    log.Fatal(err)
}
owner, err := verdifax.NewClient(verdifax.Config{APIKey: created.OwnerKey.Secret, SigningKey: ownerSigningKey})
if err != nil {
    log.Fatal(err)
}
if _, err := owner.RegisterAccountRequestKey(ctx); err != nil {
    log.Fatal(err)
}

// The owner creates member keys. These are the keys that run.
member, err := owner.CreateAccountKey(ctx, &verdifax.CreateAccountKeyRequest{Name: "payments-service"})
if err != nil {
    log.Fatal(err)
}
fmt.Println(member.ID, member.Secret)

// The owner stores and activates the account policy.
text, err := os.ReadFile("account-policy.json")
if err != nil {
    log.Fatal(err)
}
policy, err := owner.UploadAccountPolicy(ctx, string(text))
if err != nil {
    log.Fatal(err)
}
change, err := owner.ActivateAccountPolicy(ctx, policy.DocumentHash)
if err != nil {
    log.Fatal(err)
}
fmt.Println(change.ChainID, change.Sequence)

// The owner exports the runs of every key in the account.
evidence, err := owner.ExportAccountRuns(ctx, &verdifax.ExportRunsParams{From: "2026-11-01T00:00:00Z"})
if err != nil {
    log.Fatal(err)
}
fmt.Println(evidence.AccountID, evidence.Total, evidence.Truncated)
```

What an account is, and what it is not:

- The account number, such as `account-7`, is a label Verdifax assigned. It is not a verified company identity.
- An account policy is the customer's own. Verdifax did not write, review or approve it.
- Every key in the account must pass the account policy on top of its own policy. A run is admitted only when both allow.
- The account's view covers the runs its keys made through Verdifax, not runs made elsewhere.
- An owner key cannot run anything.

`ActivateAccountPolicy` reads `ChainID` (`account-N`) and `NewestActivationHash` with `GET /account/policies`, and signs the change over that chain with the `SigningKey`, as `ActivatePolicy` does. The server refuses an unsigned change to an account policy, so a client without a `SigningKey` gets `ErrSigningKeyRequired` before anything is sent. `PolicyActivationApproval` and `PolicyActivationPreimage` take the account chain the same way. `RotateAccountRequestKey` replaces the owner key's request key as `RotateRequestKey` does for a key's own: the new key proves it is held, the current key approves the change, the client signs with the new key only after the server accepts it, and after any error, a 409 included, it keeps the current key. The rotation is sealed in the account's feed with the current key's approval, so the owner key's request-key chain continues. `ClearAccountRequestKey` clears the owner key's request key. With none registered, the server refuses to activate an account policy.

`ExportAccountRuns` returns a `RunsExport`, as `ExportRuns` does. Both carry `AccountID`, and `AccountPolicyDocuments` and `AccountPolicyHistory` once the account has stored a policy. `AccountPolicyHistory` and `GetAccountPolicyHistory` keep the exact JSON bytes the server sent, so save them unchanged. `RevokeAccountKey` returns a `*NotFoundError` for a key in another account and for an owner key.

### The owner's blocks and deleted records

The owner holds two blocks on Verdifax. While `owner-replacement` is blocked, Verdifax cannot replace or revoke the owner key or start a replacement. While `verdifax-deletion` is blocked, Verdifax cannot delete one of the account's records. `GetAccount` reports both as `OwnerReplacement` and `VerdifaxDeletion`. Every change is sealed in the account's signal feed with who decided, and `verdifax-verify --signals` fails a feed that shows a Verdifax replacement or deletion after the owner's block.

```go
// The owner's client signs with the owner key's registered request key.
set, err := owner.SetAccountSetting(ctx, verdifax.AccountSettingVerdifaxDeletion, verdifax.SettingBlocked, nil)
if err != nil {
    log.Fatal(err)
}
fmt.Println(set.Value, set.AccountChange != nil) // nil when it was already blocked

// The owner deletes a record it read: the run and its record hash are signed.
deleted, err := owner.DeleteRun(ctx, runID, recordHash, nil)
if err != nil {
    log.Fatal(err)
}
fmt.Println(deleted.RunDeletion.DeletionHash)
```

`SetAccountSetting` and `DeleteRun` sign with the client's `SigningKey` over the account number, the change and its subject: the value for a setting, `RUN_ID:RECORD_HASH` for a deletion. `OwnerChangePreimage` returns the exact bytes. Verdifax never holds the owner's request key, so it cannot make a signature with it, and `verdifax-verify --signals --owner-request-key` confirms every owner change in the feed was signed with the owner's key. A client without a `SigningKey` gets `ErrSigningKeyRequired`, and a bad setting, value, run number or record hash is refused, before anything is sent. The account number is read with `GET /account` unless `OwnerChangeOptions.AccountID` gives it. Each checks that the answer seals exactly what it signed, and returns an error otherwise: `SetAccountSetting` accepts an `account_change` that is the change it signed, or null when the value was already set, and refuses any other answer, including one with no `account_change` field; `DeleteRun` accepts only a `run_deletion` that is the deletion it signed. `recordHash` is a completed run's `RecordHash`, or a stopped run's receipt hash. A public record is withdrawn with `UnpublishRun` before it can be deleted. The owner's own deletions are never blocked.

`AdminDeleteRun` and `AdminReplaceOwnerKey` are Verdifax's side, each sealed in the account's feed as Verdifax's decision and refused with a 409 `*APIError` while the owner blocks it. `AdminReplaceOwnerKey` takes the account's number, N in `account-N`, and emails a one-time link to the address on file. Its answer carries neither the link nor a key: the new owner key is made when the owner opens the link, and the claim page, not the SDK, calls `POST /owner-key/claim`.

To put a new customer key in an existing account, an admin passes its number: `admin.AdminCreateKey(ctx, "payments-service", verdifax.AdminCreateKeyOptions{AccountID: 7})`. Without it, the key gets an account of its own. A key never moves to another account.

### Account stop

One call stops the account. The owner and Verdifax each hold a stop of their own, and each lifts only its own; the account runs only while neither stands. While a stop stands, every new run is refused with a sealed deny receipt (`fired_rule_id` `account_stop`, reason code `ACCOUNT_STOPPED`, HTTP 422, an `*APIError` carrying its `RecordHash`). Runs already in progress finish, and the stop's record counts them. A stop never revokes or changes a key. Each stop and each lift is sealed in the account's feed as an `account.stopped` or `account.resumed` event, an `AccountStopRecord` saying who decided, when, with what scope and the SHA-256 of any reason; it says nothing about why.

```go
// The owner's client signs with the owner key's registered request key.
stopped, err := owner.StopAccount(ctx, &verdifax.StopAccountOptions{
    Signoffs: verdifax.StopSignoffsRefuse, // default accept
    Webhooks: verdifax.StopWebhooksPause,  // default continue
    Reason:   "incident 42",               // only its SHA-256 is sealed
})
if err != nil {
    log.Fatal(err)
}
fmt.Println(stopped.Stopped, stopped.AccountStop.RunsInProgress)

// Later: lift the owner's stop. The place lifted is read from GetAccountStop.
resumed, err := owner.ResumeAccount(ctx, nil)
```

`StopAccount` signs with the client's `SigningKey`, the owner key's request key, over `AccountStopSubject`: the action, `key=` the owner key's id, the scope, and `reason_sha256=` the reason's SHA-256 or nothing, after the account and the change `account.stopped` in `OwnerChangePreimage`. The owner key's id is read from `ListAccountKeys` (the one unrevoked owner key) unless `KeyID` gives it, and the account from `GET /account` unless `AccountID` does. With `Unsigned` it sends no signature and reads nothing first: the record then seals the statement that it is the server's word. A member key its owner granted `account_stop` stops this way, and can never lift a stop. `ResumeAccount` is always signed, over `account.resumed` and the place of the stop it lifts (`lifts=`). Both refuse a bad scope, a reason over 1000 bytes or a missing `SigningKey` before anything is sent, and both check that the record in the answer carries what was sent, the owner as decider and the signature sent with this client's public key (or, unsigned, the unsigned statement), and return an error otherwise. The shared vector `testdata/sdk-account-stop-vector.json` fixes the subject and the signature for all four SDKs.

While a stop whose scope refuses sign-offs stands, `SignOff` returns a `*SignOffRefusedError`: HTTP 409, its `Refusal` the sealed `SignOffRefusalRecord` (also a `signoff.refused` event in the feed), checked to keep the signature and nonce this client sent, and its `RecordHash` the refusal's hash. `errors.As` still finds its `*APIError`. A refused sign-off is not a sign-off, and `PendingSignOffs` never counts one.

The owner's third setting, `AccountSettingVerdifaxStop` (`verdifax-stop`), blocks Verdifax's own stop while `blocked`; `SetAccountSetting` signs it as `setting.verdifax_stop`, and `GetAccountStop` reports it beside the stops standing and the runs in progress now. The server accepts a stop, and this setting, only while its round 64 release setting is on; lifting a stop always works.

The fourth setting, `AccountSettingOwnerReads` (`owner-reads`), decides whether the owner key reads the account's records. While it is `allowed`, the owner key opens the record, receipts and reports of every run of the account, and the attestation receipts of every key of the account; it is `blocked` until the owner allows it, and the change is signed as `setting.owner_reads` and sealed as the others are.

The fifth setting, `AccountSettingHardware` (`hardware`), decides whether the account's runs must carry a verified hardware report, from verifier v0.48.0's server release on: `HardwareRequired` (a run whose report fails halts with no record, leaving only its sealed failure receipt), `HardwareNotRequired` (such a run seals without one, and its record says so) or `required:aws-sev-snp` (required, and only from that platform). An account that has not chosen follows the server: required on a server with a hardware agent, not required on one without. Each run's record discloses the requirement it ran under. A determinism check is the exception: it takes no hardware report, whatever the requirement, and its records disclose no hardware requirement. `Account.Hardware` shows the requirement, with its `Value` and `Source`. `CheckHardwareSetting` checks a value before sending. The change is signed as `setting.hardware` and sealed as the others are.

The sixth setting, `AccountSettingSkipGapsAfterCleanHandoff` (`skip-gaps-after-clean-handoff`), decides whether the account skips its restore gaps after a handoff that lost nothing, from verifier v0.49.0's server release on. After a restore from backup, every chain of the account gets a sealed restore gap naming the places it skips: that stays the default (`SettingBlocked`). With `SettingAllowed`, the account gets none when the machine that stopped did so in order and the restored database holds every place it had. `Account.SkipGapsAfterCleanHandoff` shows it. The change is signed as `setting.skip_gaps_after_clean_handoff` and sealed as the others are.

The seventh setting, `AccountSettingProgramCheck` (`program-check`), decides whether a run of the account must name a program its owner registered, from verifier v0.50.0's server release on: `ProgramCheckRequired` (a run naming no active record of the account's own list is refused before transport, leaving only its sealed deny receipt) or `ProgramCheckNotRequired` (a run takes its program as stated, and its record says so). From verifier v0.52.0's server release on, the refused run is a `run.refused` event in the feed, and its deny receipt has `fired_rule_id` `program_check` and a `decision_reason_code` such as `PROGRAM_NOT_REGISTERED` or `PROGRAM_REVOKED`. `Attest` returns an `*APIError` whose `ErrorStage` is `PROGRAM`, carrying its `RecordHash`. Before that release the refusal was sealed as a failure receipt at stage `program`. An account that has not chosen follows the server, and production's default is `required`. The owner registers a program with `RegisterAccountProgram(ctx, ProgramRecordInput{ProgramID, ProgramVersion, ProgramHash, HardwareClass, Routes}, opts)` and sends the answer's `Record.RecordHash` as each run's `registry_record_hash`; `RevokeAccountProgram(ctx, recordHash, opts)` revokes it and `ListAccountPrograms(ctx)` lists the records and the check. Each registration and revocation is signed by the owner key's request key over the record's hash (`ProgramRecordHash`) and sealed in the account's signal feed. `Account.ProgramCheck` shows the check, with its `Value` and `Source`.

### Member key tool allowlist

`CreateAccountKeyRequest.AllowedTools` grants a new member key an allowlist: one or more distinct names from the verdifax-mcp tools (`verify_record`, `verify_feed`, `get_record`, `list_records`, `read_feed`, `list_pending_signoffs`, `get_signoffs`, `test_policy`, `seal_decision`, `prepare_signoff`) and `account_stop`. The server seals it, sorted, in the key's `key.created` record, and refuses the key (403) on every route its tools do not call, apart from the key check (`GET /stats`) and the key's own request-key registration (`POST /keys/request-key`). Owner powers, lifting a stop and an approver's sign-off can never be granted, and the SDK refuses such a name, an unknown one or a repeat before sending. `CreateAccountKey` checks that the answer carries the allowlist sorted. `GetAllowedTools` reads a key's own allowlist from `GET /stats`, nil when it has none.

### Board summary and response times

`CreateSummary(ctx, from, to)` asks Verdifax to seal a period summary (`verdifax.period-summary.v1`): figures counted from the account's signal feed for the period, up to a feed head Verdifax puts on the public log, each with the digest of the exact events it counts, anchored on the public log. A figure is a count of sealed events, or a time in whole seconds over the events it lists; nothing in a summary judges them. The period must have ended at least 15 minutes ago. A summary already sealed for the same period over the same feed comes back with `Reused` true. The answer's `Head` is the feed-head statement the summary counted up to, as put on the public log, and `GetSummaryHead` serves it again after later events reach the feed; save it beside the summary and give it to `verdifax-verify --summary --summary-head` when the feed page you check no longer ends with it. `GetSummary` reads one as the server stored and anchored it, `ListSummaries` lists them, and `DownloadSummaryReport` writes the PDF for a board, which prints the sealed figures as stated.

`GetResponseTimes(ctx, from, to, opts)` returns the response-time report (`verdifax.response-times.v1`): for each result of the period, the wait from its entry on the public log to its first sign-off, its first approval and the decision in force, with the sealed record times beside, held against the customer's own target when its policy seals one or `opts.Target` gives one. `Standing` states the comparison as measured. A sign-off in it means a registered approver key signed approve or reject; it does not show who held the key. With `opts.Pack` the report carries the feed it was counted from.

This SDK returns these documents as the server sent them, keeping their exact bytes, and never recounts them: `verdifax-verify` recounts a saved summary or report from the feed. A `signoff.target_passed` event's entry is a `SignOffTargetPassedRecord`: a target's deadline passed with no sign-off of the kind it compares on the public log. A `run.sealed` entry (`RunSealedRecord`) carries `SignOffTarget`, a `SealedTarget`, when the policy seals the target in the result, and a refused run's receipt context carries the same shape as `response_target`. The shared vector `testdata/sdk-board-summary-vector.json` holds answers built by the server's own code.

### Rule in force

`RuleInForce(document, policyHistory)` names the policy change each decision in a record or receipt was made under: the record's `epa.account_policy_gate` and `epa.policy_gate`, or a receipt's `receipt_context`. A refusal for missing fields sealed before round 64 names no change on the receipt; its receipt context gives it, or else the policy history (the JSON `GetPolicyHistory` or `GetAccountPolicyHistory` returns), which is then required: the change in force at the refusal's clock, compared to the nanosecond. With a history the answer also gives each change's place, chain and time. It makes no request, and `verdifax-verify` stays the check of the history and the records. The shared vector `testdata/sdk-rule-in-force-vector.json` fixes its answers for all four SDKs.

## Sign-off

A sign-off is a person's decision, approve or reject, on one exact result: a completed run's record, a refused or halted run's receipt, or a whole job by its final step. The approver signs it on your machine with an approver key, and Verdifax logs it on the public log. Each sign-off names the account's sign-off before it, so a removed or reordered sign-off breaks the chain.

```go
// On the approver's machine: a new approver key, and the proof that its
// holder has the private key. Nothing is sent.
_, approverKey, err := verdifax.GenerateRequestKey()
if err != nil {
    log.Fatal(err)
}
publicKey, proof, err := verdifax.ApproverKeyProof(approverKey)
if err != nil {
    log.Fatal(err)
}

// The owner registers the public key with its proof, so the owner never
// holds the approver's private key. The SDK checks the proof first.
approver, err := owner.RegisterApprover(ctx, &verdifax.RegisterApproverRequest{
    Name:      "Dana, credit review",
    PublicKey: publicKey,
    Proof:     proof,
})
if err != nil {
    log.Fatal(err)
}
fmt.Println(approver.ID, approver.PublicKey)

// A record's digest is bundle_anchor.anchored_digest in its bundle.
bundle, err := client.GetRunArtifacts(ctx, runID)
if err != nil {
    log.Fatal(err)
}
var sealed struct {
    BundleAnchor struct {
        AnchoredDigest string `json:"anchored_digest"`
    } `json:"bundle_anchor"`
}
if err := json.Unmarshal(bundle, &sealed); err != nil {
    log.Fatal(err)
}

// The approver signs the decision; a member key submits it. Only the
// note's SHA-256 is sent, never its text.
signOff, err := client.SignOff(ctx, verdifax.SignOffTarget{
    Kind:   verdifax.SignOffTargetRecord,
    RunID:  runID,
    Digest: sealed.BundleAnchor.AnchoredDigest,
}, verdifax.SignOffApprove, approverKey, &verdifax.SignOffOptions{Note: "Checked the income figures."})
if err != nil {
    log.Fatal(err)
}
fmt.Println(signOff.Sequence, signOff.SignOffHash)

// Saves the sign-offs on the run for verdifax-verify --signoff.
signOffs, err := client.GetSignOffs(ctx, runID, nil)
if err != nil {
    log.Fatal(err)
}
saved, err := json.Marshal(signOffs)
if err != nil {
    log.Fatal(err)
}
if err := os.WriteFile("signoffs.json", saved, 0o600); err != nil {
    log.Fatal(err)
}

// The owner saves the account's whole chain for verdifax-verify --signoff-history.
// It ends with the chain's head statement, anchored on the public log, so the
// verifier reports the history complete as of that time (since v0.31.0).
history, err := owner.GetSignOffHistory(ctx)
if err != nil {
    log.Fatal(err)
}
if err := os.WriteFile("signoff-history.json", history, 0o600); err != nil {
    log.Fatal(err)
}
```

Then run `verdifax-verify --signoff signoffs.json` with the record, and `verdifax-verify --signoff-history signoff-history.json` on its own. Since v0.22.0, verdifax-verify reads sign-offs.

What a sign-off is, and what it is not:

- An approver key is registered by the account's owner key, and is never a request key in the same account.
- A sign-off shows that the holder of a registered approver key signed that decision on that exact result, and that Verdifax logged it on the public log.
- It does not show the review was careful, the result was right, or who the person is. A key is not an identity, and the approver's name is the owner's label.
- It gates nothing on its own.
- A later sign-off on the same result supersedes the earlier one. Nothing is deleted, and revoking an approver key leaves its earlier sign-offs on the record.
- Verdifax did not review the result.

The target names the result by what its public-log entry covers. A record's `Digest` is its `bundle_anchor.anchored_digest` from `GetRunArtifacts`, a receipt's is its hash, and a job's is its final step's anchored digest, with `JobID` set. The server refuses any other digest.

`RegisterApprover` takes exactly one of `ApproverKey`, the approver's private key, from which it makes the proof on your machine, and `PublicKey` with `Proof`, as `ApproverKeyProof` returns them on the approver's machine. It checks a ready-made proof before sending, and refuses an empty name or one over 200 bytes, and the client's own `SigningKey` as the approver key. No private key is sent.

`SignOff` reads the chain, `account-N`, and the newest sign-off with `GetNewestSignOff`, hashes `Note` on your machine, signs with the approver key, the current time and a fresh nonce, and submits. An empty `Note` means no note: it is not hashed, and no `note_hash` is sent. It returns an error if the record the server sends back differs from what was signed in its signature, approver key, decision, previous sign-off hash or target. It refuses a bad target kind, run ID, digest or decision, a missing approver key, and the client's own `SigningKey` as the approver key, before sending anything. An HTTP 409 comes back as an `*APIError`: the chain moved because another sign-off came first, or the digest is not the result's. It is not retried. A member key uses `/signoffs` and `/runs/{id}/signoffs`. Set `AsOwner` in `SignOffOptions` or `AccountRouteOptions` to use the owner key's `/account` routes. `SignOffPreimage` returns the bytes an approver key signs, and `ApproverKeyProof` builds the registration proof without sending it.

`ExportAccountRuns` carries the account's sign-offs in `SignOffs`, as the exact JSON bytes the server sent.

## Signal feed

Every control signal Verdifax recorded for the account is one event in the account's feed, in order, each with its sealed entry, or, for an event whose entry is a record since deleted, that record's tombstone: a successful run (`run.sealed`), a refused, halted or failed run, a policy change, a sign-off, an approver key registered or revoked, a member, feed or owner key created or revoked, a record made public or withdrawn (`run.published`, `run.unpublished`), a change to the account, to a key's terms or to a key's request key (`account.changed`), a deleted record's tombstone (`run.deleted`), a restore gap (`chain.gap`) and an interrupted entry (`chain.interrupted`). A key change's entry is `verdifax.key-change.v2`, which seals `decided_by`: `owner`, or `verdifax_admin` for a key Verdifax created or revoked. A `verdifax.key-change.v1` entry carries no `decided_by`; each was the owner's. Each event's place and the previous event's hash are sealed inside its entry before that entry is anchored on the public log. The feed shows the signals Verdifax recorded for the account. It cannot show a signal Verdifax never recorded.

From the round 64 server release, an account that turns a feature on also sees `account.stopped` and `account.resumed` (an `AccountStopRecord`), `setup.changed` (a `SetupChangeRecord`: the request declared one setup and the watch saw another; it never says which model ran), `review.due` (a `PolicyReviewDueRecord`: the review date the policy declares passed while it was in force), `signoff.target_passed` and `signoff.refused` (a `SignOffRefusalRecord`). While the policy in force watches the setup, a `run.sealed` entry also carries `setup_hash`, the run's setup fingerprint, and a refused run's receipt context carries it too when the watch counts refused runs (`include_refused`). An account that turns nothing on sees nothing new. Each record keeps the exact bytes the server sent, and reading them needs the `verdifax-verify` release that reads them, named in the verifier's release notes. The SDK reads a feed holding a kind it does not know as it reads any other, and a webhook may name any of the kinds.

A `run.sealed` entry carries `rules_at_seal` (`RunSealedRecord.RulesAtSeal`) only when the account's hardware requirement or program check changed, or the program record the run named was revoked, while the run was in flight. Its `hardware` and `program_check`, each a value and its source (`account`, `default` or `server`), state the rules in force when the run was sealed, its `program_record` is present only with the value `revoked`, and the run's own record still states the rules it started with. From verifier v0.52.0's server release on, the receipt of a refused, halted or failed run carries `rules_at_seal` the same way, in its `receipt_context`. `verdifax-verify` reads it on a `run.sealed` entry since v0.51.0 and on a receipt since v0.52.0; an earlier release fails a receipt, or a feed, that holds it.

A feed key reads the feed and nothing else. The owner key creates one with `CreateFeedKey` and revokes it with `RevokeFeedKey`.

```go
// The owner key creates a feed key. Its secret is shown once.
feedKey, err := owner.CreateFeedKey(ctx, "siem", nil)
if err != nil {
    log.Fatal(err)
}
feed, err := verdifax.NewClient(verdifax.Config{APIKey: feedKey.Secret})
if err != nil {
    log.Fatal(err)
}

// Follows the feed from the last sequence already read. Store each
// sequence and its event hash once its event is handled, and start from
// them next time.
opts := &verdifax.FollowSignalsOptions{AfterEventHash: lastEventHashRead, OnHead: func(head *verdifax.FeedHead) {
    fmt.Println("the feed's highest event is", head.Sequence, "as of", head.StatedAt)
}}
err = feed.FollowSignals(ctx, lastSequenceRead, opts, func(event verdifax.SignalEvent) error {
    fmt.Println(event.Data.Sequence, event.Data.Kind, event.Data.RunID)
    return nil
})
var stopped *verdifax.FollowSignalsError
if errors.As(err, &stopped) {
    // Resume from stopped.After with AfterEventHash: stopped.AfterEventHash.
    log.Printf("stopped after sequence %d: %v", stopped.After, stopped.Err)
}
```

`GetSignals` reads one page: the events after `After`, oldest first, at most `Limit` (1 to 500, 100 by default), held open up to `Wait` (a whole number of seconds from 0 to 25) when there is no new event yet. The HTTP timeout of a feed read is at least its wait plus 30 seconds, whatever the client's own timeout. `FollowSignals` reads each page from the page before's `next_after`, holds each read open for 25 seconds by default, and retries a failed read with the client's retry policy. It refuses a page that would make it skip or repeat an event. It stops when the handler returns an error or the context ends, with a `*FollowSignalsError` whose `After` is the last sequence the handler finished, so following again from there loses nothing. A handler returns `verdifax.ErrStopFollowing` to stop without an error. Both refuse a bad `After`, `Limit` or `Wait` before sending anything. Set `AsOwner` to read the feed with the owner key on `GET /account/signals`.

A page that reaches the feed's end also carries the feed's head in `SignalPage.Head`, a `FeedHead` (`verdifax.feed-head.v1`): Verdifax's statement of the feed's highest event (`Sequence`) and that event's hash (`HeadHash`), made at `StatedAt` and anchored on the public log as its own entry. The head is not an event. A page served while the head could not be anchored has none. `FollowSignals` never passes the head to the handler: it keeps a head only when its `Sequence` is the page's `next_after` and its `HeadHash` is the event hash of the last event the handler finished in this call, after the handler has finished every event on that page. It passes each newer head to `FollowSignalsOptions.OnHead`, once per statement (a fresh statement for the same event is passed too), and returns the one kept in `FollowSignalsError.Head`, beside `FollowSignalsError.AfterEventHash`, the event hash of event `After` (empty when no event was finished and none was given), so a caller resumes with both. A follower resuming at the feed's end has no new event to finish, so store each event's `EventHash` with its sequence and pass it back as `FollowSignalsOptions.AfterEventHash`, the event hash of event `after`: the follower then keeps the head for that event. Without it, a call keeps no head until the handler finishes an event. `FollowSignals` refuses an `AfterEventHash` that is not 64 lowercase hex characters before sending anything. Since v0.34.0, `verdifax-verify --signals` checks a saved feed against its head: a feed that ends below the head fails, one that ends on the head's event is reported complete as of the head's time on the log, and a head older than `--feed-head-max-age` (24 hours by default) fails. A later event may exist after that time.

Since the server release that came with verdifax-verify v0.34.0, every registration, rotation and holder's clear of a request key on a key in an account is an `account.changed` event, sealed in the same transaction as the change: `AccountChangeRequestKeyRegistered` (`request_key.registered`) and `AccountChangeRequestKeyRotated` (`request_key.rotated`), whose `Value` is the new public key, and `AccountChangeRequestKeyCleared` (`request_key.cleared`), whose `Value` is empty. Each is decided by `owner`, the key's holder, and carries no `OwnerSignature`. A rotation, and a clear by the key's holder, carry `RequestKeyApproval`: the previous request key and its signature over the same bytes `RotateRequestKey` and `ClearRequestKey` sign. Verdifax's clear, for a holder who lost the key, is decided by `verdifax_admin` and carries none. Since v0.34.0, `verdifax-verify --signals` follows each key's request-key chain from its registration.

`verdifax.PendingSignOffs(events)` returns, in feed order, the runs whose allowing policy rule requires a person's sign-off (their `run.sealed` event says `signoff_required`) and on which no approval is in force, read as `verdifax-verify` reads it: the latest sign-off on the run's whole job governs when there is one, and otherwise the latest sign-off on its record; a receipt sign-off does not count. A run whose `run.deleted` event is in the events given is left out, since a deleted record has nothing left to sign off. The server serves every `run.sealed` event with its own entry, even after the run is deleted, so a `run.sealed` or `run.deleted` entry that names no run, a null entry included, is an error, never skipped. Pass the feed from its start, or pages that include each run's sign-offs. It makes no request.

`SignalData.Entry` is the sealed entry as the exact JSON bytes the server sent. An event whose entry is a record since deleted, such as a refused, halted or failed run's receipt, is served with a null `Entry` and the record's tombstone in `SignalData.Deleted`, a `RunDeletion` whose `LogEntries` name the deleted record's public-log entries and, for a job step deleted since the server release that came with verdifax-verify v0.34.0, whose `JobLinks` hold the step's own job links, so the feed and the job still verify without the record. An event that is its own sealed record, such as `run.sealed`, keeps its own entry, and its `Deleted` is nil. `json.Marshal` the events you read to a file and check it with `verdifax-verify --signals FILE`. To keep the head, save a `SignalPage` instead: the events from the start, and in `Head` the head kept for the last of them; each event and the head keep the exact bytes the server sent. `SignalEventHash` returns an event's hash: the SHA-256 of `verdifax.signal.v1`, the kind, the entry's hash, the account, the sequence and the previous event's hash, joined by zero bytes.

Webhooks push each event to an `https://` address after it is stored, in the same envelope the feed serves, and retry a failed delivery for up to 24 hours. A delivery is a copy: the pull feed and the public log are the record, and a missed delivery is read again from the feed.

```go
// The owner key subscribes, from a client whose SigningKey is the owner
// key's request key. nil types delivers every kind. The secret is shown once.
hook, err := owner.CreateWebhook(ctx, "https://hooks.example.com/verdifax",
    []string{verdifax.SignalRunRefused, verdifax.SignalRunHalted, verdifax.SignalRunFailed}, nil)
if err != nil {
    log.Fatal(err)
}
webhookSecret := hook.Secret

// checkAuth admits only a delivery signed with this subscription's secret,
// checked against the raw body as received.
checkAuth := func(r *http.Request, body []byte) (*verdifax.SignalEvent, error) {
    return verdifax.VerifyWebhook(r.Header, body, webhookSecret, 0, time.Time{})
}
http.HandleFunc("/verdifax", func(w http.ResponseWriter, r *http.Request) {
    body, err := io.ReadAll(r.Body)
    if err != nil {
        http.Error(w, "the body could not be read", http.StatusBadRequest)
        return
    }
    event, err := checkAuth(r, body)
    if err != nil {
        http.Error(w, "the delivery did not verify", http.StatusUnauthorized)
        return
    }
    fmt.Println(event.Data.Sequence, event.Data.Kind)
    w.WriteHeader(http.StatusNoContent)
})
```

`VerifyWebhook` follows the Standard Webhooks scheme. The secret is `whsec_` and base64. The signed content is `webhook-id`, a dot, `webhook-timestamp`, a dot and the raw body bytes, and any one of the `v1` signatures in `webhook-signature` may match, compared in constant time. It refuses a timestamp more than the tolerance from now in either direction; a tolerance of 0 means 5 minutes, and a zero time means now. The timestamp is whole seconds in ASCII digits, leading zeros allowed, and must fit an int64. Header names may be in any case. `webhook-id` or `webhook-timestamp` given twice with the same value is read once, and with two values is refused; `webhook-signature` given on several lines is read as the lines joined with a space. The base64 after `whsec_` may omit its `=` padding. Its error says which check failed and never holds the secret.

`CreateWebhook` refuses an address that does not start with `https://`, and a type that is not a signal kind (one of the `Signal` constants) or is named twice, before sending anything. The server checks the address too, and refuses one that is not https on a public host. An account holds at most ten subscriptions. `ListWebhooks` lists them without their secrets, `DeleteWebhook` ends one, and its undelivered events stay in the feed.

From verifier v0.35.0's server release on, a webhook is added and removed only with its record in the account's feed: an `account.changed` event, `WebhookSubscribed` or `WebhookDeleted`, signed with the client's `SigningKey`, the owner key's request key, over `WebhookValue(url, types)`, which is `sha256=` and the SHA-256 of the address exactly as sent, then ` kinds=` and the kinds sorted and joined with commas, or `all`. The record never holds the address, which can carry a token, and Verdifax, which never holds the owner's request key, cannot add a destination for the account's events. Send the address exactly as the server stores it: the server refuses another form with HTTP 400 naming the stored one. A client without a `SigningKey` gets `ErrSigningKeyRequired` before anything is sent. `CreateWebhook` signs the subscription; `DeleteWebhook` reads it from `ListWebhooks` and signs its value, and returns a `WebhookDeletion`; both check the sealed record in the answer and return an error if it does not carry what was sent. The account's label is read from `GetAccount` unless `opts` names it. A new subscription receives its own record's event first, and a removed one is not sent the event that removes it. `verdifax-verify --signals` lists the subscriptions in place at the end of a feed read from its start. The shared vector `testdata/sdk-webhook-change-vector.json` fixes the value for all four SDKs. `ListWebhookDeliveries` shows each delivery's status, attempts and last answer.

`GetFailureReceipt` returns the sealed failure receipt of a run that failed with a server error, as the exact JSON bytes the server sent. It names the request and the stage that failed. A failed run from before failure receipts comes back as a `*NotFoundError`.

## Provider helpers

`AttestClaudeResponse` and `AttestOpenAIResponse` attest a prompt and response as one payload: canonical JSON, exactly `{"prompt":...,"provider":...,"response":...}` with sorted keys and no extra whitespace, UTF-8, with `provider` set to `anthropic` or `openai`. `FormatProviderPayload` builds that text. `FormatProviderPayloadBytes` takes the response as bytes: valid UTF-8 is carried as its text, and other bytes as `base64:` and their standard base64, as the Python, Node and R SDKs do. All four Verdifax SDKs produce the same bytes. A helper call from an earlier version used a different payload, so it gave a different hash for the same text; records already stored are not touched.

```go
run, err := client.AttestClaudeResponse(ctx, programID, routeID, recordHash,
    "What is the boiling point of water?", "100 C at sea level.",
    verdifax.WithGovern())
```

The helpers no longer send AI output for review unless you ask, which changes earlier behavior. Pass `verdifax.WithGovern()` to also send the response text as `AIOutputText` for the AIVP review, which runs on Anthropic in production.

Pass `verdifax.WithPolicyContext(policyContext)` and `verdifax.WithExpectedPolicyHash(policyHash)` to set the policy fields described under Policies. The helpers send an `AttestedContext`, so the actor values are accepted.

Pass `verdifax.WithJob(link)` to place the response in a job. `RecordHash` and `SignedRequest` come back as they do from `Attest`, and on the `APIError` of a refused or halted run.

## Optional execute fields

`ExecuteRequest` and `AttestRequest` accept `AttestedContext`, `ReproducibilityContext`, `RequestSubstance`, `AuthorizationChain`, `RegulatoryScaffolding` and `CausalGraph`, on `Execute`, `Attest`, `ExecuteBatch` and `VerifyDeterminism`. In a completed run's sealed record each is recorded as supplied, except the values the server observes itself (in `request_substance`, `latency.total_ms`, the authentication method and key, and the origin hashes it fills; in `regulatory_scaffolding`, empty data-residency regions it fills), and Verdifax does not check that what you declare is true. A refused or halted run's receipt holds none of these blocks, but its `receipt_context` seals the declared policy inputs (such as subject and object identifiers) when the policy names its author and its rules ran. The server defines the fields of each block, and refuses a field it does not define, there or anywhere in the request, with a 400 `*APIError` that names it. The SDK itself adds none. The client derives `attested` and `Declared` from the fields you provide. Leave out `origin.source_ip_hash` and `origin.user_agent_hash` in `RequestSubstance`: the server computes them. `Execute`, `Attest` and `VerifyDeterminism` refuse them before sending, and a batch row that sets them fails in `Results`. An `AttestedContext` key the server does not read, and a request that sets both `Payload` and `PayloadText`, are refused before sending on every path.

They also accept `PolicyContext` and `ExpectedPolicyHash`, which the SDK checks before sending, as described under Policies.

`Execute`, `Attest` and `VerifyDeterminism` check that `ProgramID` and `RegistryRecordHash` are 64 lowercase hex characters and that `RouteID` is 1 to 256 printable ASCII characters.

## Environment capture

`CaptureEnvironment(opts)` records the Go version, the platform, the module dependencies built into the binary, the git commit and any seeds you declare. Set the result as `ReproducibilityContext` on an `ExecuteRequest` or `AttestRequest`. Detection is best effort, and a value it cannot read is left out. The server records these values as given and does not check them.

## Determinism check

`VerifyDeterminism` runs one payload twice on the server and compares the manifest hashes. `Deterministic` is true when both runs ended with the same status, completed, refused or halted, and sealed the same hash. Both runs are recorded, with the status `probe`, or `stage_error` for a replay that sealed nothing or whose record could not be anchored on the probe's in-process ledger.

## Errors

An input the SDK refuses before sending anything, such as a malformed hash or a missing field, is a `*ValidationError`: fix the input and never retry it. A non-2xx answer is an `*AuthError` (401), a `*NotFoundError` (404) or an `*APIError`. Its `Message` is the body's `error`, then `message`, then `detail` text, or the raw body; `Body()` returns the whole body, so a caller can read fields such as `error_code`. On a 422 that refused or halted a run, `APIError.ErrorStage` names the stage. Use `errors.As` to tell them apart.

## Authentication

Every authenticated endpoint expects the API key in the
`X-Verdifax-Key` header. The Client injects it automatically when
the Config carries `APIKey`.

Provision an API key via:

```bash
curl -X POST https://api.verdifax.com/admin/keys \
  -H "Content-Type: application/json" \
  -d '{"name": "go-sdk-prod"}'
```

The response carries the secret **once**, store it immediately.
After that, the orchestrator stores only its hash.

## Request signing

A trial key, which is what a pilot receives, needs a request key: it seals nothing until one is registered. Its holder can then replace the request key but not clear it; only Verdifax can clear it, for a holder who lost it, after which the trial key again seals nothing until a new one is registered, and for a key in an account the clearing is sealed in that account's feed as an account change. On a production key, request signing is optional, and a client with no signing key sends the same requests as before.

You can register an Ed25519 public key on your API key, so that each run must also be signed with a private key that only you hold. The key pair is created on your machine, and Verdifax receives only the public key.

```go
// Run once, then store privateKey as a secret. It is 32 raw bytes.
_, privateKey, err := verdifax.GenerateRequestKey()
if err != nil {
    log.Fatal(err)
}

client, err := verdifax.NewClient(verdifax.Config{
    APIKey:     os.Getenv("VERDIFAX_API_KEY"),
    SigningKey: privateKey,
})
if err != nil {
    log.Fatal(err)
}

ctx := context.Background()

// Sends the public key with its proof.
if _, err := client.RegisterRequestKey(ctx); err != nil {
    log.Fatal(err)
}

// Execute, Attest, AttestClaudeResponse, AttestOpenAIResponse, ExecuteBatch
// and VerifyDeterminism now sign.
run, err := client.Execute(ctx, &verdifax.ExecuteRequest{
    ProgramID:          "1111111111111111111111111111111111111111111111111111111111111111",
    RouteID:            "demo-attestation",
    RegistryRecordHash: "2222222222222222222222222222222222222222222222222222222222222222",
    PayloadText:        "first signed attestation",
})

// Replaces the key. The current key approves the change, and this client
// then signs with the new key.
_, newKey, err := verdifax.GenerateRequestKey()
if err != nil {
    log.Fatal(err)
}
if _, err := client.RotateRequestKey(ctx, newKey); err != nil {
    log.Fatal(err)
}

// Stops requiring signatures on this API key. The current key approves it,
// and this client then drops its key and sends unsigned requests.
err = client.ClearRequestKey(ctx)
```

`Config.SigningKey` also accepts the 64 bytes of an `ed25519.PrivateKey`, converted with `verdifax.SigningKey(key)`.

Registering a key changes that API key for every client that uses it: the server then refuses a run without a valid signature, so every caller on the key needs the private key. Each request carries the time and a fresh random nonce. The server refuses a repeated nonce and a time more than five minutes from its own clock.

In a batch each row carries its own signature and nonce, and the server checks them as it reaches that row. A row refused for its signature comes back in `Results`, so a repeated batch returns HTTP 200 with failed rows, and a row reached more than five minutes after it was signed fails the same way. A determinism check uses one signature for the request, and repeating it returns HTTP 403.

The SDK signs in version 2: it serializes the request once and signs those exact bytes, which also cover any job block. A signed call sends only `signed_request`, that text as a string, and `request_signature`. `SignedRequest` on the response, on each batch result, on a determinism response and on the `APIError` of a refused or halted run holds the exact text. To check a record against it, save it unchanged to a file and pass the file to `verdifax-verify --request FILE`. `SignRequest` still returns the version 1 form, which cannot carry a job.

Once a key is registered, the server needs that key's approval to replace or clear it, so `RotateRequestKey` and `ClearRequestKey`, and `RotateAccountRequestKey` and `ClearAccountRequestKey` for the owner key, need the current key as `Config.SigningKey`. For a key in an account, the registration, the rotation with that approval, and the clear are each sealed in the account's signal feed as an account change (see [Signal feed](#signal-feed)). When another change replaced the request key after this client signed, the server answers HTTP 409, "the request key changed since this change was signed", returned as an `*APIError` with the server's message and not retried; the client keeps its key, so read the registration again before signing a new change. If `RotateRequestKey` times out, the server may have made the change, so try the new key. After `ClearRequestKey` succeeds, the client drops its signing key and sends unsigned requests, because the server refuses a signature on an API key with no registered key. `AdminClearRequestKey` clears the key on an API key by ID, for a holder who lost it. The ID can name any API key, so the calling client keeps its own signing key.

A signature shows who requested the run, not that they accepted the outcome.

## Trust model

This SDK does NOT verify sealed
manifests or records on its own. Besides its HTTP calls, it signs
requests and owner changes and computes a few hashes and checks
(signal event hashes and webhook signatures). For offline verification with no Verdifax
dependency, use the open-source [`verdifax-verify`](https://github.com/Verdifax/verdifax-verify)
CLI, at its latest release (signed binaries with SLSA provenance on its GitHub
Releases), which checks both audit bundles and deny or halt receipts.

## License

MIT, see [LICENSE](LICENSE).
