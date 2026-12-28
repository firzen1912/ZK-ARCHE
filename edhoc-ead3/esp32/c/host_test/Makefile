CC = gcc
CFLAGS = -std=c11 -O2 -Wall -Wextra -Werror
.PHONY: test
test: host_test
	./host_test

host_test: test.c vectors.inc ../common/role_proof.c ../common/role_proof.h
	$(CC) $(CFLAGS) -I../common test.c ../common/role_proof.c -lsodium -o $@

vectors.inc: ../../../vectors/role_proof.json generate.py
	python3 generate.py $< > $@.tmp && mv $@.tmp $@
