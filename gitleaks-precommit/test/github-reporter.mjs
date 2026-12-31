// node:test reporter that turns failures into GitHub workflow annotations (readable via the public API),
// plus one summary notice with the run's counts and the end of stderr, for failures outside any test.
const esc = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => esc(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
const tag = `${process.platform} node ${process.versions.node}`;

export default async function* githubReporter(source) {
  const diagnostics = [];
  let stderr = "";
  for await (const event of source) {
    if (event.type === "test:diagnostic") diagnostics.push(event.data.message);
    if (event.type === "test:stderr") stderr = (stderr + event.data.message).slice(-3000);
    if (event.type !== "test:fail") continue;
    const { name, details, file, line } = event.data;
    const err = details && details.error;
    if (err && err.failureType === "subtestsFailed") continue;
    const cause = (err && (err.cause || err)) || {};
    const text = [cause.message || String(err || "failed without an error"), cause.stack && cause.stack.split("\n").slice(1, 6).join("\n")].filter(Boolean).join("\n").slice(0, 4000);
    const where = file ? `file=${escProp(file.replace(/^.*[\\/](test[\\/])/, "gitleaks-precommit/$1").replace(/\\/g, "/"))},line=${line || 1},` : "";
    yield `::error ${where}title=${escProp(`${tag}: ${name}`)}::${esc(text)}\n`;
  }
  yield `::notice title=${escProp(`${tag}: test summary`)}::${esc([diagnostics.join("\n"), stderr && `--- stderr (end) ---\n${stderr}`].filter(Boolean).join("\n"))}\n`;
}
