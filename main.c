#include <Windows.h>
#include <tchar.h>
#include <winnt.h>
#include <stdio.h>
#include <psapi.h>

BOOL EnableWindowsPrivilege(WCHAR *Privilege)
{
	/* Tries to enable privilege if it is present to the Permissions set. */
	LUID luid;
	TOKEN_PRIVILEGES tp;
	HANDLE currentProcess = GetCurrentProcess();
	HANDLE currentToken;
	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	if (!LookupPrivilegeValue(NULL, Privilege, &luid))
		return FALSE;
	if (!OpenProcessToken(currentProcess, TOKEN_ALL_ACCESS, &currentToken))
		return FALSE;
	if (!AdjustTokenPrivileges(currentToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), (PTOKEN_PRIVILEGES)NULL, (PDWORD)NULL))
		return FALSE;
	return TRUE;
}

BOOL IsElevated()
{
	BOOL fRet = FALSE;
	HANDLE hToken = NULL;
	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
	{
		TOKEN_ELEVATION Elevation;
		DWORD cbSize = sizeof(TOKEN_ELEVATION);
		if (GetTokenInformation(hToken, TokenElevation, &Elevation, sizeof(Elevation), &cbSize))
		{
			fRet = Elevation.TokenIsElevated;
		}
	}
	if (hToken)
	{
		CloseHandle(hToken);
	}
	return fRet;
}

HANDLE GetAccessToken(DWORD pid)
{

	/* Retrieves an access token for a process */
	HANDLE currentProcess = NULL;
	HANDLE AccessToken = NULL;
	DWORD LastError;

	// Enable SeDebugPrivilege (dubbed SE_DEBUG_NAME by constant variable)
	if (!EnableWindowsPrivilege(SE_DEBUG_NAME))
	{
		wprintf(L"Could not enable privilege!\n");
		return 1;
	}

	if (pid == 0)
	{
		currentProcess = GetCurrentProcess();
	}
	else
	{
		currentProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, TRUE, pid);
		if (!currentProcess)
		{
			LastError = GetLastError();
			wprintf(L"ERROR: OpenProcess(): %d\n", LastError);
			return (HANDLE)NULL;
		}
	}
	if (!OpenProcessToken(currentProcess, TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY, &AccessToken))
	{
		LastError = GetLastError();
		wprintf(L"ERROR: OpenProcessToken(): %d\n", LastError);
		return (HANDLE)NULL;
	}
	return AccessToken;
}

int main(int argc, WCHAR **argv)
{
#undef main
	DWORD LastError, pid = 0;

	if (!IsElevated())
	{
		MessageBox(NULL, "You have to run this process as administrator!", "Error", NULL);
		return 1;
	}

	if (argc > 1)
	{
		SC_HANDLE manager = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
		int e = GetLastError();
		printf("OpenSCManager: %d\n", e);

		SC_HANDLE tis = OpenServiceA(manager, "TrustedInstaller", SERVICE_ALL_ACCESS);
		e = GetLastError();
		printf("OpenService: %d\n", e);

		StartService(tis, 0, NULL);
		e = GetLastError();
		printf("StartService: %d\n", e);
	}

	// Get the list of process identifiers.
	DWORD aProcesses[1024], cbNeeded, cProcesses;
	unsigned int i;

	if (!EnumProcesses(aProcesses, sizeof(aProcesses), &cbNeeded))
	{
		return 1;
	}

	// Calculate how many process identifiers were returned.
	cProcesses = cbNeeded / sizeof(DWORD);

	char lsass[] = {"C:\\Windows\\System32\\lsass.exe"};
	char ti[] = {"C:\\Windows\\servicing\\TrustedInstaller.exe"};
	// Print the name and process identifier for each process.
	for (i = 0; i < cProcesses; i++)
	{
		if (aProcesses[i] != 0)
		{
			TCHAR szProcessName[MAX_PATH] = TEXT("<unknown>");
			// Get a handle to the process.
			HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION |
											  PROCESS_VM_READ,
										  FALSE, aProcesses[i]);

			char exe_path[1028];
			ZeroMemory(exe_path, 1028);
			GetModuleFileNameExA(hProcess, 0, exe_path, sizeof(exe_path) - 1);

			if (argc < 2 && !strcmp(exe_path, lsass))
			{
				pid = aProcesses[i];
				break;
			}
			else if (argc >= 2 && !strcmp(exe_path, ti))
			{
				pid = aProcesses[i];
				break;
			}
		}
	}

	if (!pid)
	{
		MessageBox(NULL, "Can't find good pid to elevate!", "Error", NULL);
		exit(1);
	}

	/* Process ID definition */
	if ((pid == NULL) || (pid == 0))
		return 1;

	wprintf(L"[+] Pid Chosen: %d\n", pid);

	// Retrieves the remote process token.
	HANDLE pToken = GetAccessToken(pid);
	int rett = GetLastError();

	//These are required to call DuplicateTokenEx.
	SECURITY_IMPERSONATION_LEVEL seImpersonateLevel = SecurityImpersonation;
	TOKEN_TYPE tokenType = TokenPrimary;
	HANDLE pNewToken = NULL;
	if (!DuplicateTokenEx(pToken, MAXIMUM_ALLOWED, NULL, seImpersonateLevel, tokenType, &pNewToken))
	{
		DWORD LastError = GetLastError();
		wprintf(L"ERROR: Could not duplicate process token [%d]\n", LastError);
		return 1;
	}
	wprintf(L"Process token has been duplicated.\n");

	/* Starts a new process with SYSTEM token */
	if (!EnableWindowsPrivilege(SE_ASSIGNPRIMARYTOKEN_NAME))
	{
		wprintf(L"Could not enable privilege assign primary token SE_ASSIGNPRIMARYTOKEN_NAME!\n");
		return 1;
	}
	if (!EnableWindowsPrivilege(SE_CREATE_TOKEN_NAME))
	{
		wprintf(L"Could not enable privilege SE_CREATE_TOKEN_NAME!\n");
		return 1;
	}
	if (!EnableWindowsPrivilege(TEXT("SeDelegateSessionUserImpersonatePrivilege")))
	{
		wprintf(L"Could not enable privilege SeDelegateSessionUserImpersonatePrivilege!\n");
		return 1;
	}
	if (!EnableWindowsPrivilege(SE_IMPERSONATE_NAME))
	{
		wprintf(L"Could not enable privilege SE_IMPERSONATE_NAME!\n");
		return 1;
	}

	if (argc < 2)
	{
		STARTUPINFO si;
		PROCESS_INFORMATION pi;
		ZeroMemory(&si, sizeof(STARTUPINFO));
		ZeroMemory(&pi, sizeof(PROCESS_INFORMATION));
		si.cb = sizeof(si);
		BOOL ret;

		HMODULE adbLib = LoadLibrary("advapi32.dll");
		WCHAR exe[2048];
		ZeroMemory(exe, 2048);
		GetModuleFileNameExW(GetCurrentProcess(), 0, exe, sizeof(exe) - 1);
		BOOL(*CreateProcessWithTokenWPtr)
		(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION) = GetProcAddress(adbLib, "CreateProcessWithTokenW");
		ret = (*CreateProcessWithTokenWPtr)(pNewToken, LOGON_NETCREDENTIALS_ONLY, exe, L"-A -B", CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
		//CreateProcessWithTokenW(pNewToken, LOGON_NETCREDENTIALS_ONLY, L"C:\\Windows\\System32\\cmd.exe", NULL, CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
		if (!ret)
		{
			DWORD lastError;
			lastError = GetLastError();
			wprintf(L"CreateProcessWithTokenW: %d\n", lastError);
			return 1;
		}
		else
		{
			printf("Escalated");
		}
	}
	else 
	{
		STARTUPINFO si;
		PROCESS_INFORMATION pi;
		ZeroMemory(&si, sizeof(STARTUPINFO));
		ZeroMemory(&pi, sizeof(PROCESS_INFORMATION));
		si.cb = sizeof(si);
		BOOL ret;

		HMODULE adbLib = LoadLibrary("advapi32.dll");
		WCHAR exe[] = L"C:\\windows\\system32\\cmd.exe";
		BOOL(*CreateProcessWithTokenWPtr)
		(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION) = GetProcAddress(adbLib, "CreateProcessWithTokenW");
		ret = (*CreateProcessWithTokenWPtr)(pNewToken, LOGON_NETCREDENTIALS_ONLY, exe, L"-A -B", CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
		//CreateProcessWithTokenW(pNewToken, LOGON_NETCREDENTIALS_ONLY, L"C:\\Windows\\System32\\cmd.exe", NULL, CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
		if (!ret)
		{
			DWORD lastError;
			lastError = GetLastError();
			wprintf(L"CreateProcessWithTokenW: %d\n", lastError);
			return 1;
		}
		else
		{
			printf("Escalated");
		}
	}
	return 0;
}