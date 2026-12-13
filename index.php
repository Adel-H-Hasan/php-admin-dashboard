<?php
require __DIR__.'/config.php';
$page=max(1,(int)($_GET['page']??1));
$search=trim($_GET['q']??'');
$notice='';

function requireAdmin(): void { if(empty($_SESSION['admin_id'])){http_response_code(401);exit('Please sign in as an administrator.');} }
function storeImage(array $file, string $folder): string
{
    if($file['error']!==UPLOAD_ERR_OK || $file['size']>2*1024*1024) throw new RuntimeException('Choose an image under 2 MB.');
    $mime=(new finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
    $types=['image/jpeg'=>'jpg','image/png'=>'png','image/webp'=>'webp'];
    if(!isset($types[$mime])) throw new RuntimeException('Use a JPG, PNG, or WebP image.');
    $directory=__DIR__.'/uploads'; if(!is_dir($directory))mkdir($directory,0755,true);
    $name=bin2hex(random_bytes(12)).'.'.$types[$mime];
    if(!move_uploaded_file($file['tmp_name'],$directory.'/'.$name)) throw new RuntimeException('Could not save the image.');
    return 'uploads/'.$name;
}

if($_SERVER['REQUEST_METHOD']==='POST' && ($_POST['action']??'')==='login'){
    checkCsrf();
    $q=$pdo->prepare('SELECT * FROM users WHERE email=? AND is_banned=0');$q->execute([trim($_POST['email']??'')]);$user=$q->fetch();
    if($user && in_array($user['role'],['admin','super_admin'],true) && password_verify($_POST['password']??'',$user['password'])){session_regenerate_id(true);$_SESSION['admin_id']=(int)$user['id'];$_SESSION['admin_name']=$user['name'];$_SESSION['role']=$user['role'];header('Location: index.php');exit;}
    $notice='Admin login failed.';
}

if(!empty($_SESSION['admin_id']) && $_SERVER['REQUEST_METHOD']==='POST'){
    checkCsrf(); requireAdmin(); $action=$_POST['action']??'';
    try {
        if($action==='logout'){$_SESSION=[];session_destroy();header('Location: index.php');exit;}
        if($action==='category-add'){$name=trim($_POST['name']??'');if($name==='')throw new RuntimeException('Enter a category name.');$pdo->prepare('INSERT INTO categories(name) VALUES(?)')->execute([$name]);$notice='Category added.';}
        if($action==='category-update'){$name=trim($_POST['name']??'');if($name==='')throw new RuntimeException('Enter a category name.');$pdo->prepare('UPDATE categories SET name=? WHERE id=?')->execute([$name,(int)$_POST['id']]);$notice='Category updated.';}
        if($action==='category-delete'){$pdo->prepare('DELETE FROM categories WHERE id=?')->execute([(int)$_POST['id']]);$notice='Category deleted.';}
        if($action==='user-update'){
            $role=$_POST['role']??'user';if(!in_array($role,['user','admin','super_admin'],true))throw new RuntimeException('Choose a valid role.');
            if($role==='super_admin' && $_SESSION['role']!=='super_admin')throw new RuntimeException('Only a super admin can assign the super-admin role.');
            $pdo->prepare('UPDATE users SET role=?,is_banned=? WHERE id=?')->execute([$role,isset($_POST['is_banned'])?1:0,(int)$_POST['id']]);$notice='User access updated.';
        }
        if($action==='product-add'){
            $name=trim($_POST['name']??'');$price=$_POST['price']??'';$category=($_POST['category_id']??'')!==''?(int)$_POST['category_id']:null;
            if($name===''||!is_numeric($price)||$price<0)throw new RuntimeException('Enter a product name and a valid price.');
            $image=isset($_FILES['image'])&&$_FILES['image']['error']!==UPLOAD_ERR_NO_FILE?storeImage($_FILES['image'],__DIR__.'/uploads'):null;
            $pdo->prepare('INSERT INTO products(category_id,name,price,image_path) VALUES(?,?,?,?)')->execute([$category,$name,$price,$image]);$notice='Product added.';
        }
        if($action==='product-update'){$name=trim($_POST['name']??'');$price=$_POST['price']??'';if($name===''||!is_numeric($price)||$price<0)throw new RuntimeException('Enter a product name and a valid price.');$pdo->prepare('UPDATE products SET name=?,price=? WHERE id=?')->execute([$name,$price,(int)$_POST['id']]);$notice='Product updated.';}
        if($action==='product-delete'){
            $q=$pdo->prepare('SELECT image_path FROM products WHERE id=?');$q->execute([(int)$_POST['id']]);$path=$q->fetchColumn();
            $pdo->prepare('DELETE FROM products WHERE id=?')->execute([(int)$_POST['id']]);if($path && str_starts_with($path,'uploads/'))@unlink(__DIR__.'/'.$path);$notice='Product deleted.';
        }
        if($action==='request-status'){$status=$_POST['status']??'pending';if(!in_array($status,['pending','processing','completed'],true))throw new RuntimeException('Choose a valid status.');$pdo->prepare('UPDATE requests SET status=? WHERE id=?')->execute([$status,(int)$_POST['id']]);$notice='Request status updated.';}
    } catch (Throwable $error) { $notice=$error instanceof RuntimeException?$error->getMessage():'That change could not be saved. Check for duplicate values.'; }
}

if(empty($_SESSION['admin_id'])):
?><!doctype html><meta charset="utf-8"><title>Admin sign in</title><h1>Admin sign in</h1><p><?=h($notice)?></p><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="login"><label>Email <input type="email" name="email" required></label><label>Password <input type="password" name="password" required></label><button>Sign in</button></form><?php exit; endif;

requireAdmin();
$stats=['users'=>(int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn(),'products'=>(int)$pdo->query('SELECT COUNT(*) FROM products')->fetchColumn(),'categories'=>(int)$pdo->query('SELECT COUNT(*) FROM categories')->fetchColumn(),'pending'=>(int)$pdo->query("SELECT COUNT(*) FROM requests WHERE status='pending'")->fetchColumn(),'revenue'=>(float)$pdo->query("SELECT COALESCE(SUM(amount),0) FROM requests WHERE status='completed'")->fetchColumn()];
$offset=($page-1)*10;
$recentQuery=$pdo->prepare('SELECT requests.*,users.name AS customer FROM requests LEFT JOIN users ON users.id=requests.user_id ORDER BY requests.id DESC LIMIT 10 OFFSET ?');$recentQuery->bindValue(1,$offset,PDO::PARAM_INT);$recentQuery->execute();$recent=$recentQuery->fetchAll();
$categoryQuery=$pdo->prepare('SELECT * FROM categories ORDER BY id DESC LIMIT 10 OFFSET ?');$categoryQuery->bindValue(1,$offset,PDO::PARAM_INT);$categoryQuery->execute();$categories=$categoryQuery->fetchAll();
$productQuery=$pdo->prepare('SELECT products.*,categories.name AS category FROM products LEFT JOIN categories ON categories.id=products.category_id ORDER BY products.id DESC LIMIT 10 OFFSET ?');$productQuery->bindValue(1,$offset,PDO::PARAM_INT);$productQuery->execute();$products=$productQuery->fetchAll();
$userQuery=$pdo->prepare('SELECT id,name,email,role,is_banned FROM users ORDER BY id DESC LIMIT 10 OFFSET ?');$userQuery->bindValue(1,$offset,PDO::PARAM_INT);$userQuery->execute();$users=$userQuery->fetchAll();
$totalRows=(int)$pdo->query('SELECT (SELECT COUNT(*) FROM users)+(SELECT COUNT(*) FROM categories)+(SELECT COUNT(*) FROM products)+(SELECT COUNT(*) FROM requests)')->fetchColumn();$totalPages=max(1,(int)ceil($totalRows/40));
$allCategories=$pdo->query('SELECT id,name FROM categories ORDER BY name')->fetchAll();
?><!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin dashboard</title><link rel="stylesheet" href="style.css"></head><body>
<aside><h2>Control panel</h2><a href="#overview">Overview</a><a href="#users">Users</a><a href="#categories">Categories</a><a href="#products">Products</a><a href="#recent">Requests</a><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="logout"><button class="link-button">Sign out</button></form></aside>
<main><header><span>Admin Dashboard</span><span><?=h($_SESSION['admin_name'])?> · <?=h($_SESSION['role'])?></span></header><p><?=h($notice)?></p>
<section id="overview"><h1>Overview</h1><div class="stats"><?php foreach(['Users'=>'users','Products'=>'products','Categories'=>'categories','Pending requests'=>'pending','Completed revenue'=>'revenue'] as $label=>$key):?><article><span><?=h($label)?></span><strong><?= $key==='revenue'?'JD '.number_format($stats[$key],2):$stats[$key] ?></strong></article><?php endforeach;?></div></section>
<section id="users"><h2>Users</h2><p>Showing 10 recent users. Only a super admin can grant the super-admin role.</p><table><tr><th>Name</th><th>Email</th><th>Access</th></tr><?php foreach($users as $user):?><tr><td><?=h($user['name'])?></td><td><?=h($user['email'])?></td><td><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="user-update"><input type="hidden" name="id" value="<?=$user['id']?>"><select name="role"><option <?= $user['role']==='user'?'selected':'' ?>>user</option><option <?= $user['role']==='admin'?'selected':'' ?>>admin</option><?php if($_SESSION['role']==='super_admin'):?><option <?= $user['role']==='super_admin'?'selected':'' ?>>super_admin</option><?php endif;?></select><label><input type="checkbox" name="is_banned" value="1" <?= $user['is_banned']?'checked':'' ?>> Ban</label><button>Save</button></form></td></tr><?php endforeach;?></table></section>
<section id="categories"><h2>Categories</h2><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="category-add"><input name="name" placeholder="New category" required><button>Add</button></form><table><tr><th>Name</th><th>Update or delete</th></tr><?php foreach($categories as $c):?><tr><td><?=h($c['name'])?></td><td><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="category-update"><input type="hidden" name="id" value="<?=$c['id']?>"><input name="name" value="<?=h($c['name'])?>" required><button>Save</button></form><form method="post" onsubmit="return confirm('Delete this category?')"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="category-delete"><input type="hidden" name="id" value="<?=$c['id']?>"><button>Delete</button></form></td></tr><?php endforeach;?></table></section>
<section id="products"><h2>Products and services</h2><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="product-add"><input name="name" placeholder="Name" required><input name="price" type="number" min="0" step="0.01" placeholder="Price" required><select name="category_id"><option value="">No category</option><?php foreach($allCategories as $c):?><option value="<?=$c['id']?>"><?=h($c['name'])?></option><?php endforeach;?></select><input type="file" name="image" accept="image/png,image/jpeg,image/webp"><button>Add product</button></form><table><tr><th>Product</th><th>Category</th><th>Price</th><th>Actions</th></tr><?php foreach($products as $product):?><tr><td><?=h($product['name'])?></td><td><?=h($product['category']??'—')?></td><td><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="product-update"><input type="hidden" name="id" value="<?=$product['id']?>"><input name="name" value="<?=h($product['name'])?>" required><input type="number" min="0" step="0.01" name="price" value="<?=h((string)$product['price'])?>" required><button>Save</button></form></td><td><form method="post" onsubmit="return confirm('Delete this product?')"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="product-delete"><input type="hidden" name="id" value="<?=$product['id']?>"><button>Delete</button></form></td></tr><?php endforeach;?></table></section>
<section id="recent"><h2>Requests and orders</h2><table><tr><th>Request</th><th>Customer</th><th>Amount</th><th>Status</th></tr><?php foreach($recent as $r):?><tr><td><?=h($r['title'])?></td><td><?=h($r['customer']??'Guest')?></td><td>JD <?=number_format((float)$r['amount'],2)?></td><td><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf())?>"><input type="hidden" name="action" value="request-status"><input type="hidden" name="id" value="<?=$r['id']?>"><select name="status"><?php foreach(['pending','processing','completed'] as $status):?><option <?= $r['status']===$status?'selected':'' ?>><?=$status?></option><?php endforeach;?></select><button>Update</button></form></td></tr><?php endforeach;?></table></section><p class="pagination">Page <?=$page?> of <?=$totalPages?> · <?php if($page>1):?><a href="?page=<?=$page-1?>">Previous</a><?php endif;?> <?php if($page<$totalPages):?><a href="?page=<?=$page+1?>">Next</a><?php endif;?></p></main></body></html>
