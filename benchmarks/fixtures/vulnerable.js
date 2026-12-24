import { exec } from "child_process";

export function handler(req, db) {
  db.query("SELECT * FROM users WHERE id = " + req.query.id);
  exec("convert " + req.query.file);
  eval(req.body.expression);
}
