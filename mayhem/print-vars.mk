# print the flags/objects a src/<tool>/Makefile builds with (used by mayhem/build.sh)
mayhem-print-%:
	@echo $($*)
