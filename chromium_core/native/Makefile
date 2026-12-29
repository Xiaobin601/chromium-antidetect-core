# Copyright (c) 2026 Antidetect Chromium Contributors.
# Use of this source code is governed by a BSD-3-Clause license that can be
# found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause.

ifeq ($(origin CXX),default)
CXX := /usr/bin/clang++
endif
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Werror

HEADERS := antidetect_prng.h antidetect_config.h antidetect_noise.h
LIB_SRCS := antidetect_config.cc antidetect_noise.cc
LIB_OBJS := $(LIB_SRCS:.cc=.o)
TEST_BIN := test_antidetect_core

.PHONY: all test clean

all: $(TEST_BIN)

%.o: %.cc $(HEADERS)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TEST_BIN): test_antidetect_core.cc $(LIB_OBJS) $(HEADERS)
	$(CXX) $(CXXFLAGS) test_antidetect_core.cc $(LIB_OBJS) -o $@

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -f $(LIB_OBJS) $(TEST_BIN)
