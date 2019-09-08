del a.exe
gcc main.c -o a.exe -w -D_WIN32_WINNT=0x603 -lpsapi -DPSAPI_VERSION=1 -g