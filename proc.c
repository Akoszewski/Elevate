#include <windows.h>
#include <stdio.h>
#include <tchar.h>
#include <winnt.h>
#include <psapi.h>

BOOL EnableWindowsPrivilege(WCHAR* Privilege)
{
	/* Tries to enable privilege if it is present to the Permissions set. */
	LUID luid;
	TOKEN_PRIVILEGES tp;
	HANDLE currentProcess = GetCurrentProcess();
	HANDLE currentToken;
	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	if (!LookupPrivilegeValueW(NULL, Privilege, &luid))
		return FALSE;
	if (!OpenProcessToken(currentProcess, TOKEN_ALL_ACCESS, &currentToken))
		return FALSE;
	if (!AdjustTokenPrivileges(currentToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), (PTOKEN_PRIVILEGES)NULL, (PDWORD)NULL))
		return FALSE;
	return TRUE;
}

// To ensure correct resolution of symbols, add Psapi.lib to TARGETLIBS
// and compile with -DPSAPI_VERSION=1

void PrintProcessNameAndID(DWORD processID)
{
    TCHAR szProcessName[MAX_PATH] = TEXT("<unknown>");

    // Get a handle to the process.

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION |
                                      PROCESS_VM_READ,
                                  FALSE, processID);

    // Get the process name.

    char exe_path[1028];
    ZeroMemory(exe_path, 1028);

    if (NULL != hProcess)
    {
        HMODULE hMod;
        DWORD cbNeeded;

        if (EnumProcessModules(hProcess, &hMod, sizeof(hMod),
                               &cbNeeded))
        {
            GetModuleBaseName(hProcess, hMod, szProcessName,
                              sizeof(szProcessName) / sizeof(TCHAR));
        }

        GetModuleFileNameExA(hProcess, 0, exe_path, sizeof(exe_path) - 1);
    }

    // Print the process name and identifier.

    _tprintf(TEXT("%s (PID: %u) %s\n"), szProcessName, processID, exe_path);

    // Release the handle to the process.

    CloseHandle(hProcess);
}

int main(void)
{
    if (!EnableWindowsPrivilege(SE_DEBUG_NAME))
	{
		wprintf(L"Could not enable privilege SE_DEBUG_NAME!\n");
		return 1;
	}
    if (!EnableWindowsPrivilege(PROCESS_QUERY_INFORMATION))
	{
		wprintf(L"Could not enable privilege assign primary token PROCESS_QUERY_INFORMATION!\n");
		return 1;
	}
    if (!EnableWindowsPrivilege(PROCESS_VM_READ))
	{
		wprintf(L"Could not enable privilege assign primary token PROCESS_VM_READ!\n");
		return 1;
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

    // Print the name and process identifier for each process.

    for (i = 0; i < cProcesses; i++)
    {
        if (aProcesses[i] != 0)
        {
            PrintProcessNameAndID(aProcesses[i]);
        }
    }
    getchar();
    return 0;
}