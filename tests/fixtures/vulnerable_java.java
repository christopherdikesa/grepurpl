import java.sql.Statement;
class Vulnerable {
    void scan(Statement statement, String input) throws Exception {
        statement.executeQuery("SELECT * FROM users WHERE name='" + input + "'");
        Runtime.getRuntime().exec("sh -c " + input);
    }
}
