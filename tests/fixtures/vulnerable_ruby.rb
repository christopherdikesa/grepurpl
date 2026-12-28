def vulnerable(db, input, params)
  db.execute("SELECT * FROM users WHERE name='" + input + "'")
  eval(params[:code])
end
