// Tiny static server for the demo page. Serves only demo/ and deployments/.
const http = require("http");
const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
const ALLOWED = ["demo", "deployments"];
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".json": "application/json", ".png": "image/png", ".css": "text/css" };

function serve(port = Number(process.env.PORT || 8080)) {
  const server = http.createServer((req, res) => {
    let url = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (url === "/") url = "/demo/index.html";
    const file = path.normalize(path.join(ROOT, url));
    const top = path.relative(ROOT, file).split(path.sep)[0];
    if (!file.startsWith(ROOT) || !ALLOWED.includes(top) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404).end("not found");
      return;
    }
    res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream", "cache-control": "no-store" });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}

if (require.main === module) {
  serve().then((s) => console.log(`demo page at http://127.0.0.1:${s.address().port}/`));
}
module.exports = { serve };
