# palletjack - build and test
#   make test      native Linux test build (real core, mock platform layer)
#   make windows   cross-compile build/palletjack.dll with mingw-w64
#   make           both
CXX       ?= g++
MINGW_CXX ?= x86_64-w64-mingw32-g++
CXXFLAGS  ?= -std=c++17 -O2 -Wall -Wextra

all: test windows

build:
	mkdir -p build

build/palletjack_test: src/palletjack.cpp tests/palletjack_test.cpp | build
	$(CXX) $(CXXFLAGS) -Wno-unused-function -Isrc tests/palletjack_test.cpp -o $@

test: build/palletjack_test
	./build/palletjack_test

build/palletjack.dll: src/palletjack.cpp | build
	$(MINGW_CXX) $(CXXFLAGS) -shared -static -o $@ src/palletjack.cpp -ladvapi32

windows: build/palletjack.dll

clean:
	rm -rf build

.PHONY: all test windows clean
