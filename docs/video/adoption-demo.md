# Two-minute adoption demo — script and storyboard

Status: draft sample for owner approval. Not recorded, not published.
Record only the real terminal/UI with seeded synthetic data.

# Two-minute video: masked read, held write (script)

Status: script and storyboard sample only. Nothing here is recorded,
published, or approved. Recording uses the real UI and a real terminal
only — no generated or illustrated UI. A short sample cut goes to the
owner for approval before the full recording is produced or posted.

Format: 16:9, black-and-white title/end cards with the real Curlix
logo, clean frame (app/terminal only, no other tabs or notifications),
seeded demo data with synthetic names/values, narration aligned to the
on-screen action, no subtitles or captions.

| Time | On screen (real UI / terminal) | Narration |
|---|---|---|
| 0:00-0:10 | Title card: "Curlix — masked read, held write" | "An AI agent asks for customer data. Curlix decides what it sees, and what needs a human." |
| 0:10-0:30 | Terminal: client config points at the Curlix listener; agent running | "The client dials the Curlix Agent next to the database. Same driver, same credentials — only host and port change." |
| 0:30-0:55 | MCP client (Claude or Cursor): ask for recent customers; result shows [email] in place of raw addresses | "A read on the governed path returns with configured masking applied. The agent gets the shape of the data, not the raw addresses." |
| 0:55-1:25 | Agent proposes a DELETE; tool returns pending_approval with review link; Curlix UI shows the exact call held | "A delete is different. The exact call is held. Nothing reaches the database while it waits." |
| 1:25-1:45 | A different admin approves in the real UI; agent retries the identical call; result returns in chat | "A human approves that exact call. The agent retries it unchanged — a changed statement would need a new decision." |
| 1:45-2:00 | Activity/audit view: caller, masking, hold, approver; end card with docs URL placeholder | "Read masked, write held, decision recorded. That is Curlix on the governed path." |

Claims safety rules for narration: say "configured masking
on governed paths" and "held for approval" — no absolutes, no claim
that bypass traffic is covered, no internal status, no personal names.

## Sample approval gate

1. Record a 20-30 second sample (title card + masked read) with the
   real UI/terminal and seeded demo data.
2. Owner reviews sample for accuracy, framing, narration, no subtitles.
3. Only after sample approval: record the full two minutes, then seek
   separate approval before posting anywhere.

---

# Storyboard sample (not recorded)

Six frames, black-and-white. Each frame is a plan for a real UI or
terminal recording — the preview image is a layout sample, not a
screenshot and not evidence of a recording.

| # | Frame | Visual plan | On-screen text |
|---|---|---|---|
| 1 | Title | BW card, real logo, title text | Masked read, held write |
| 2 | Listener | Terminal: agent running, client DSN host/port | Same driver. New host and port. |
| 3 | Masked read | MCP client result with [email] values | Configured masking on the governed path |
| 4 | Held write | pending_approval + exact DELETE in Curlix UI | Held. Not executed. |
| 5 | Approval | Different admin approves; identical retry | Approved exact call runs once |
| 6 | Audit + end | Activity list; BW end card | Decision recorded |

Sample approval is required before recording.
