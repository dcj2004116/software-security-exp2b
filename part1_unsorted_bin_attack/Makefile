CC      = gcc
CFLAGS  = -g -no-pie -fno-stack-protector -Wall

all: unsorted_attack

unsorted_attack: unsorted_attack.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f unsorted_attack

.PHONY: all clean
