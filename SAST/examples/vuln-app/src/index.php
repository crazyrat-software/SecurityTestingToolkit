<?php
// Deliberately vulnerable PHP for the sastkit selftest. Do not copy.
$db = new mysqli("localhost", "app", "app", "shop");

$id = $_GET['id'];
$result = $db->query("SELECT * FROM orders WHERE id = " . $id);   // SQL injection

echo "<h1>Order for " . $_GET['name'] . "</h1>";                  // reflected XSS

system("ping -c 1 " . $_GET['host']);                             // command injection
