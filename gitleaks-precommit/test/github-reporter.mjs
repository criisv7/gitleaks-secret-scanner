// node:test reporter that turns failures into GitHub workflow annotations (readable via the public API).
const esc = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => esc(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

export default async function* githubReporter(source) {
  for await (const event of source) {
    if (event.type !== "test:fail") continue;
    const { name, details, file, line } = event.data;
    const err = details && details.error;
    if (!err || (err.failureType === "subtestsFailed")) continue;
    const cause = err.cause || err;
    const text = [cause.message, cause.stack && cause.stack.split("\n").slice(1, 6).join("\n")].filter(Boolean).join("\n").slice(0, 4000);
    const where = file ? `file=${escProp(file.replace(/^.*[\\/](test[\\/])/, "gitleaks-precommit/$1").replace(/\\/g, "/"))},line=${line || 1},` : "";
    yield `::error ${where}title=${escProp(`${process.platform} node ${process.versions.node}: ${name}`)}::${esc(text)}\n`;
  }
}
