.PHONY: demo test
demo:
	python3 -B -m absinthe
test:
	python3 -B -m unittest -v
