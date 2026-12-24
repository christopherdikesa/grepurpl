import { exec } from "child_process";

export function handler(req, db) {
  const sql = "SELECT * FROM users WHERE id = " + req.query.id;
  db.query(sql);
  exec("convert " + req.query.file);
  eval(req.body.expression);
}
