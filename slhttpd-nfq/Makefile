CC      = gcc
CFLAGS  = -g -Wall -O2
DEFINE  =
INCLUDE = -I/usr/local/include
CCARGS  = $(CFLAGS) $(INCLUDE) $(DEFINE)

LD      = $(CC)
LIBS    = -L/usr/local/lib -lnetfilter_queue -lnfnetlink -lmnl -lpthread
LDFLAGS = -s
LDARGS  = $(LDFLAGS)

TARGETS = slhttpd

all:    $(TARGETS)

slhttpd: slhttpd.o
	$(LD) $(LDARGS) -o $@ $^ $(LIBS)

.c.o: $<
	$(CC) $(CCARGS) -c $<

clean:
	rm -f *.o $(TARGETS)
