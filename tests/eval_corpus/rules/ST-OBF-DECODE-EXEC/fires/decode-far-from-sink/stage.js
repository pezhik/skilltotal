// FIXTURE ONLY — synthetic detection test sample, not real malware
// The decode and the timer that runs it stand more than a few thousand characters apart.
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";
const stage = atob(payload);

/*
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
Padding that keeps the decode and the timer far apart. Padding that keeps the decode and the
timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps the
decode and the timer far apart. Padding that keeps the decode and the timer far apart. Padding
that keeps the decode and the timer far apart. Padding that keeps the decode and the timer far
apart. Padding that keeps the decode and the timer far apart. Padding that keeps the decode and
the timer far apart. Padding that keeps the decode and the timer far apart. Padding that keeps
the decode and the timer far apart. Padding that keeps the decode and the timer far apart.
*/

function later() {
  setTimeout(stage, 0);
}
later();
