<?php

use Illuminate\Support\Facades\Route;

Route::post('/api/auth/setup-admin.php', [App\Http\Controllers\AuthController::class, 'setup']);
Route::post('/api/auth/login.php', [App\Http\Controllers\AuthController::class, 'login']);
Route::post('/api/auth/logout.php', [App\Http\Controllers\AuthController::class, 'logout']);
Route::get('/api/auth/me.php', [App\Http\Controllers\AuthController::class, 'me']);

Route::get('/api/auth/employees.php', [App\Http\Controllers\EmployeeController::class, 'index']);
Route::post('/api/auth/employees.php', [App\Http\Controllers\EmployeeController::class, 'store']);
Route::put('/api/auth/employees.php', [App\Http\Controllers\EmployeeController::class, 'update']);
Route::delete('/api/auth/employees.php', [App\Http\Controllers\EmployeeController::class, 'destroy']);

Route::get('/{path?}', function () {
    return response()->file(public_path('index.html'));
})->where('path', '.*');
