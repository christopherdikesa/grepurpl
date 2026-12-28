using System.Diagnostics;
using System.Data.SqlClient;
class Vulnerable {
    void Scan(string input, SqlConnection connection) {
        var command = new SqlCommand("SELECT * FROM users WHERE name='" + input + "'", connection);
        Process.Start("cmd", "/c " + input);
    }
}
