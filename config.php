<?php
session_start();
$pdo=new PDO('mysql:host=localhost;dbname=admin_demo;charset=utf8mb4','root','',[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
function h(string $v):string{return htmlspecialchars($v,ENT_QUOTES,'UTF-8');}
function csrf():string{$_SESSION['csrf']??=bin2hex(random_bytes(32));return $_SESSION['csrf'];}
function checkCsrf():void{if(!hash_equals($_SESSION['csrf']??'',$_POST['csrf']??'')){http_response_code(419);exit('Form expired. Go back and try again.');}}
