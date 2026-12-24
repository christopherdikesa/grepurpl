import { execFile } from "child_process";

export function handler(req, db) {
  db.query("SELECT * FROM users WHERE id = ?", [req.query.id]);
  execFile("convert", [req.query.file]);
  JSON.parse(req.body.payload);
}
