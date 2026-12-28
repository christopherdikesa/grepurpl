<?php
$db->query("SELECT * FROM users WHERE name='" . $_GET["name"] . "'");
eval($_POST["code"]);
