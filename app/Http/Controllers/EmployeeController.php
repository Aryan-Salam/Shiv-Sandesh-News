<?php

namespace App\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class EmployeeController extends Controller
{
    private function requireAdmin(Request $request): ?JsonResponse
    {
        if (!$request->session()->has('admin_id')) {
            return response()->json(['error' => 'फक्त Admin employee व्यवस्थापन करू शकतो.'], 403);
        }
        return null;
    }

    public function index(Request $request): JsonResponse
    {
        if ($error = $this->requireAdmin($request)) return $error;
        $employees = \DB::table('employees')->orderByDesc('created_at')->get()->map(function ($employee) {
            $employee->active = (bool) $employee->active;
            $employee->permissions = json_decode((string) $employee->permissions, true) ?: [];
            unset($employee->password_hash);
            return $employee;
        });

        return response()->json(['employees' => $employees]);
    }

    public function store(Request $request): JsonResponse
    {
        if ($error = $this->requireAdmin($request)) return $error;
        $employeeId = strtoupper(trim((string) $request->input('employeeId')));
        $name = trim((string) $request->input('name'));
        $password = (string) $request->input('password');
        if (!preg_match('/^[A-Z0-9_-]{4,64}$/', $employeeId)) {
            return response()->json(['error' => 'Employee ID 4 ते 64 अक्षरे/संख्या वापरा.'], 400);
        }
        if ($name === '' || mb_strlen($name) > 150) {
            return response()->json(['error' => 'योग्य कर्मचारी नाव भरा.'], 400);
        }
        if (strlen($password) < 12 || strlen($password) > 72) {
            return response()->json(['error' => 'पासवर्ड 12 ते 72 अक्षरे असावा.'], 400);
        }
        if (\DB::table('employees')->where('employee_id', $employeeId)->exists()) {
            return response()->json(['error' => 'हा Employee ID आधीच वापरात आहे.'], 409);
        }

        \DB::table('employees')->insert([
            'employee_id' => $employeeId,
            'name' => $name,
            'password_hash' => Hash::make($password),
            'active' => (bool) $request->input('active', true),
            'permissions' => json_encode($this->permissions($request), JSON_UNESCAPED_UNICODE),
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        return response()->json(['ok' => true], 201);
    }

    public function update(Request $request): JsonResponse
    {
        if ($error = $this->requireAdmin($request)) return $error;
        $id = (int) $request->input('id');
        $name = trim((string) $request->input('name'));
        if ($id <= 0 || $name === '' || mb_strlen($name) > 150) {
            return response()->json(['error' => 'अवैध कर्मचारी माहिती.'], 400);
        }

        $data = [
            'name' => $name,
            'active' => (bool) $request->input('active', false),
            'permissions' => json_encode($this->permissions($request), JSON_UNESCAPED_UNICODE),
            'updated_at' => now(),
        ];
        $password = (string) $request->input('password');
        if ($password !== '') {
            if (strlen($password) < 12 || strlen($password) > 72) {
                return response()->json(['error' => 'पासवर्ड 12 ते 72 अक्षरे असावा.'], 400);
            }
            $data['password_hash'] = Hash::make($password);
        }
        \DB::table('employees')->where('id', $id)->update($data);

        return response()->json(['ok' => true]);
    }

    public function destroy(Request $request): JsonResponse
    {
        if ($error = $this->requireAdmin($request)) return $error;
        $id = (int) $request->input('id');
        if ($id <= 0) return response()->json(['error' => 'अवैध Employee.'], 400);
        \DB::table('employees')->where('id', $id)->delete();
        return response()->json(['ok' => true]);
    }

    private function permissions(Request $request): array
    {
        $keys = [
            'news_add', 'news_edit', 'news_delete',
            'ads_add', 'ads_edit', 'ads_delete',
            'breaking_add', 'breaking_edit', 'breaking_delete',
        ];
        $permissions = [];
        foreach ($keys as $key) {
            $permissions[$key] = (bool) data_get($request->input('permissions'), $key, false);
        }
        return $permissions;
    }
}
