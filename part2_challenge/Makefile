CC      = gcc
CFLAGS  = -g -no-pie -fno-stack-protector -Wall

all: challenge

challenge: challenge.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f challenge

.PHONY: all clean
