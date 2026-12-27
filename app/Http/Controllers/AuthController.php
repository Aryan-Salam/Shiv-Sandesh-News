<?php

namespace App\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class AuthController extends Controller
{
    public function setup(Request $request): JsonResponse
    {
        $setupToken = (string) env('SETUP_TOKEN', '');
        $providedToken = (string) $request->input('setupToken', '');

        if (strlen($setupToken) < 32 || !hash_equals($setupToken, $providedToken)) {
            return response()->json(['error' => 'Setup token अवैध आहे.'], 403);
        }

        $email = strtolower(trim((string) $request->input('email')));
        $password = (string) $request->input('password');

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return response()->json(['error' => 'योग्य ईमेल पत्ता टाका.'], 400);
        }
        if (strlen($password) < 12 || strlen($password) > 72) {
            return response()->json(['error' => 'पासवर्ड 12 ते 72 bytes दरम्यान असावा.'], 400);
        }
        if (\DB::table('admins')->count() !== 0) {
            return response()->json(['error' => 'Admin account आधीच तयार आहे. Setup बंद करा.'], 409);
        }

        \DB::table('admins')->insert([
            'email' => $email,
            'password_hash' => Hash::make($password),
            'created_at' => now(),
        ]);

        return response()->json(['ok' => true], 201);
    }

    public function login(Request $request): JsonResponse
    {
        $password = (string) $request->input('password');
        if ($password === '' || strlen($password) > 4096) {
            return response()->json(['error' => 'योग्य पासवर्ड भरा.'], 400);
        }

        if ($request->input('role') === 'employee') {
            $employeeId = strtoupper(trim((string) $request->input('employeeId')));
            $employee = \DB::table('employees')->where('employee_id', $employeeId)->first();

            if (!$employee || !(bool) $employee->active || !Hash::check($password, $employee->password_hash)) {
                return response()->json(['error' => 'Employee ID किंवा पासवर्ड चुकीचा किंवा account बंद आहे.'], 401);
            }

            $request->session()->forget(['admin_id', 'admin_email']);
            $request->session()->regenerate();
            $request->session()->put([
                'employee_db_id' => (int) $employee->id,
                'employee_id' => $employee->employee_id,
                'employee_name' => $employee->name,
                'employee_permissions' => json_decode((string) $employee->permissions, true) ?: [],
            ]);

            return response()->json(['user' => $this->employeeUser($employee)]);
        }

        $email = strtolower(trim((string) $request->input('email')));
        $admin = \DB::table('admins')->where('email', $email)->first();
        if (!$admin || !Hash::check($password, $admin->password_hash)) {
            return response()->json(['error' => 'ईमेल किंवा पासवर्ड चुकीचा आहे.'], 401);
        }

        $request->session()->forget(['employee_db_id', 'employee_id', 'employee_name', 'employee_permissions']);
        $request->session()->regenerate();
        $request->session()->put(['admin_id' => (int) $admin->id, 'admin_email' => $admin->email]);

        return response()->json(['user' => $this->adminUser()]);
    }

    public function logout(Request $request): JsonResponse
    {
        $request->session()->forget([
            'admin_id', 'admin_email', 'employee_db_id', 'employee_id',
            'employee_name', 'employee_permissions',
        ]);
        $request->session()->regenerate();

        return response()->json(['ok' => true]);
    }

    public function me(Request $request): JsonResponse
    {
        if ($request->session()->has('employee_id')) {
            $id = (int) $request->session()->get('employee_db_id');
            $employee = \DB::table('employees')->where('id', $id)->first();
            return response()->json(['user' => $employee ? $this->employeeUser($employee) : null]);
        }
        if ($request->session()->has('admin_id')) {
            return response()->json(['user' => $this->adminUser()]);
        }

        return response()->json(['user' => null]);
    }

    private function adminUser(): array
    {
        $permissions = [
            'news_add' => true, 'news_edit' => true, 'news_delete' => true,
            'ads_add' => true, 'ads_edit' => true, 'ads_delete' => true,
            'breaking_add' => true, 'breaking_edit' => true, 'breaking_delete' => true,
            'employees_manage' => true,
        ];

        return [
            'id' => (int) session('admin_id'),
            'name' => explode('@', (string) session('admin_email'))[0],
            'email' => (string) session('admin_email'),
            'role' => 'admin',
            'label' => 'Admin',
            'permissions' => $permissions,
        ];
    }

    private function employeeUser(object $employee): array
    {
        return [
            'id' => (int) $employee->id,
            'name' => (string) $employee->name,
            'employeeId' => (string) $employee->employee_id,
            'role' => 'employee',
            'label' => 'Employee',
            'permissions' => json_decode((string) $employee->permissions, true) ?: [],
        ];
    }
}
