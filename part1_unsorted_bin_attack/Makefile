CC      = gcc
CFLAGS  = -g -no-pie -fno-stack-protector -Wall

all: unsorted_attack large_bin_attack

unsorted_attack: unsorted_attack.c
	$(CC) $(CFLAGS) $< -o $@

large_bin_attack: large_bin_attack.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f unsorted_attack large_bin_attack

.PHONY: all clean
