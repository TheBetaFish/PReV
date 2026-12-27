#include <stdio.h>
#include <stdlib.h>
#define CHECK(c) do { if (!(c)) { \
	printf("FAILED %s:%d: %s\n", __FILE_NAME__, __LINE__, #c); exit(1); } } while (0)
