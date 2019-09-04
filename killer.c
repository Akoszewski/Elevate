#include <windows.h>

void Kill(int pid)
{
	HANDLE handy;
	handy = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, TRUE, pid);
	TerminateProcess(handy, 0);
}

int main()
{
    Kill(376);
    MessageBox(NULL, "xd", "xd", NULL);
    return 0;
}