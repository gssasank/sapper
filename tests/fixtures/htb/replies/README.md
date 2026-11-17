# HTB reply fixtures

HTB's MCP replies, as the client tests' stub serves them. Each file keeps a verified reply's wire shape (every
key, nesting level, type and null); every value describes one synthetic event:

- The event, teams, users and challenge are placeholders: the event is "Example CTF" (id `9999`, organisation
  "Example Org"), our team is `100001` "[AI] ai-agent-of-our-team", the other teams are `100002` to `100008`, the
  challenge is "Sample Challenge" (id `20001`), and the container address is in `203.0.113.0/24`.
- `events.json`: three rows, each with a real row's exact shape: two placeholder events
  (`9001`, and `9002`, which has no organisation keys, as some recorded rows had none) and the example event `9999`
  with the full shape of our event's row. Names, ids, organisation names, slugs, mottos, banner titles and URLs are
  placeholders.
- `my_teams.json`: the member's user id is the placeholder `1000001`, not the recorded value (a personal account id
  does not go into the repository; the type is unchanged).
- Avatar and banner URLs, in every file, are `example.invalid` placeholders.
- Times, points, positions and team and player counts are synthetic: the event runs 2026-03-02 09:00 to
  2026-03-04 09:00 UTC, the one challenge is worth 500 points, three teams solve it (rival-a, then our team, then
  rival-b), our team is placed 2nd of 8 teams with 11 players. Team sizes, participant limits, xp and the banner
  pattern are synthetic too.
- `submit_correct.json`: the reply to a correct flag. No reply to an incorrect flag has been recorded yet.
