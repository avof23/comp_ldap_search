req:
	pip freeze > requirements.txt

prepare:
	pip install -r requirements.txt

run:
	python compsearch.py