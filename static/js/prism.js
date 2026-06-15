/* Prism — compact merged offline build (2025 full pack, simplified) */
/* Put this file at static/js/prism.js */

(function(global){
  if (!global) return;
  var Prism = (function(){
    var _ = {};
    _.util = {
      type: function(o){ return Object.prototype.toString.call(o).slice(8,-1); },
      objId: (function(){
        var id=0; return function(obj){ if (!obj.__id) Object.defineProperty(obj,'__id',{value:++id}); return obj.__id; };
      }()),
      clone: function(o){ return JSON.parse(JSON.stringify(o)); },
      encode: function(tokens){
        if (typeof tokens === 'string') return tokens.replace(/&/g,'&amp;').replace(/</g,'&lt;');
        if (Array.isArray(tokens)) return tokens.map(_.util.encode);
        if (_.Token && tokens instanceof _.Token) {
          var content = _.util.encode(tokens.content);
          return new _.Token(tokens.type, content, tokens.alias);
        }
        return tokens;
      }
    };

    _.languages = {};

    _.Token = function(type, content, alias){
      this.type = type;
      this.content = content;
      this.alias = alias;
    };
    _.Token.stringify = function(o){
      if (typeof o === 'string') return o;
      if (Array.isArray(o)) return o.map(_.Token.stringify).join('');
      var classes = 'token ' + o.type + (o.alias ? ' ' + o.alias : '');
      return '<span class="'+classes+'">'+ _.Token.stringify(o.content) +'</span>';
    };

    function matchGrammar(text, grammar){
      var strarr = [text];
      for (var token in grammar){
        if (!grammar.hasOwnProperty(token) || !grammar[token]) continue;
        var patterns = Array.isArray(grammar[token]) ? grammar[token] : [grammar[token]];
        for (var p=0;p<patterns.length;p++){
          var patternObj = patterns[p];
          var inside = patternObj.inside;
          var lookbehind = !!patternObj.lookbehind;
          var greedy = !!patternObj.greedy;
          var pattern = patternObj.pattern || patternObj;
          for (var i=0;i<strarr.length;i++){
            var str = strarr[i];
            if (typeof str === 'string'){
              var match = pattern.exec(str);
              if (match){
                var from = match.index + (lookbehind ? match[1].length : 0);
                var matchStr = match[0].slice(lookbehind ? match[1].length : 0);
                var len = matchStr.length;
                var before = str.slice(0, from);
                var after = str.slice(from + len);
                var args = [i, 1];
                if (before) args.push(before);
                var wrapped = new _.Token(token, inside ? tokenize(matchStr, inside) : matchStr);
                args.push(wrapped);
                if (after) args.push(after);
                Array.prototype.splice.apply(strarr, args);
                // move index to skip over inserted token
              }
            }
          }
        }
      }
      return strarr;
    }
    function tokenize(text, grammar){
      return matchGrammar(text, grammar);
    }

    _.highlight = function(text, grammar, language){
      var tokens = tokenize(text, grammar);
      return _.Token.stringify(_.util.encode(tokens));
    };

    _.highlightElement = function(element){
      var language = (element.className.match(/language-([\w-]+)/) || [,''])[1];
      if (!language) return;
      var grammar = _.languages[language] || _.languages[language.split('-')[0]];
      if (!grammar) return;
      var code = element.textContent;
      var html = _.highlight(code, grammar, language);
      element.innerHTML = html;
      element.classList.add('prism-highlighted');
    };

    _.highlightAll = function(context){
      context = context || document;
      var elements = context.querySelectorAll('pre[class*="language-"], code[class*="language-"]');
      elements.forEach(function(el){
        var code = el.tagName.toLowerCase() === 'code' ? el : el.querySelector('code');
        if (!code) code = el;
        _.highlightElement(code);
      });
    };

    return _;
  })();

  /* Minimal helper to add languages quickly */
  function extendLanguage(name, obj){ Prism.languages[name] = obj; }

  /* Common token patterns */
  var IDENT = /[A-Za-z_$][A-Za-z0-9_$]*/;
  var NUMBER = /\b0x[\da-fA-F]+|\b\d+\.?\d*(?:e[+-]?\d+)?/;
  var STRING = /("""|'''|`[\s\S]*?`|"([^"\\\r\n]|\\.)*"|'([^'\\\r\n]|\\.)*')/;
  var COMMENT = {
    'line': { pattern: /\/\/.*/, greedy: true },
    'block': { pattern: /\/\*[\s\S]*?\*\//, greedy: true }
  };

  /* Markup (HTML/XML) */
  extendLanguage('markup', {
    'comment': /<!--[\s\S]*?-->/,
    'doctype': /<!DOCTYPE[^>]*>/i,
    'cdata': /<!\[CDATA\[[\s\S]*?\]\]>/i,
    'tag': {
      pattern: /<\/?[^\s>\/]+(?:\s+[^\s>\/=]+(?:=(?:'[^']*'|"[^"]*"|[^\s'">=]+))?)*\s*\/?>/,
      greedy: true,
      inside: {
        'tag': { pattern: /^<\/?[^\s>\/]+/, inside: { 'punctuation': /^<\/?/, 'namespace': /.+?:/ } },
        'attr-value': { pattern: /=\s*(?:'[^']*'|"[^"]*"|[^\s>]+)/, inside: { 'punctuation': [/^=/, {pattern:/^['"]|['"]$/}] } },
        'punctuation': /\/?>/,
        'attr-name': /[^\s>\/=]+/
      }
    }
  });

  /* CSS */
  extendLanguage('css', {
    'comment': /\/\*[\s\S]*?\*\//,
    'atrule': /@[\w-]+[^;{]*/,
    'selector': /[^\{\}\s][^\{\}]*?(?=\s*\{)/,
    'property': /[\w-]+(?=\s*:)/,
    'value': /:[^;]+(?=;|$)/,
    'punctuation': /[{};:,]/
  });

  /* JavaScript / TypeScript */
  extendLanguage('javascript', {
    'comment': COMMENT.line.pattern,
    'string': STRING,
    'keyword': /\b(?:if|else|for|while|do|return|function|var|let|const|new|class|extends|import|from|export|default|await|async|try|catch|finally|throw|switch|case|break|continue|in|of|instanceof|typeof)\b/,
    'boolean': /\b(?:true|false)\b/,
    'number': NUMBER,
    'operator': /--?|\+\+?|=>|<=|>=|==?=?|!=?=?|[-+*/%~^|&]=?|[<>?:]/,
    'punctuation': /[{}[\];(),.:]/
  });

  extendLanguage('typescript', Prism.languages.javascript);

  /* JSX / TSX (very simple handling: treat as javascript with markup) */
  extendLanguage('jsx', Prism.languages.javascript);
  extendLanguage('tsx', Prism.languages.javascript);

  /* Python */
  extendLanguage('python', {
    'comment': /#.*/,
    'triple-string': { pattern: /("""|''')[\s\S]*?\1/, greedy: true },
    'string': { pattern: /("|')(?:\\.|(?!\1)[^\\\r\n])*\1/, greedy: true },
    'keyword': /\b(?:def|class|if|elif|else|for|while|try|except|finally|with|as|return|import|from|pass|break|continue|lambda|yield|in|is|and|or|not|global|nonlocal|assert|del)\b/,
    'number': NUMBER,
    'operator': /[-+*/%=<>!]=?|[@,:]/,
    'punctuation': /[{}[\];(),.:]/
  });

  /* Java */
  extendLanguage('java', {
    'comment': /\/\/.*|\/\*[\s\S]*?\*\//,
    'string': STRING,
    'keyword': /\b(?:public|private|protected|class|interface|extends|implements|new|return|if|else|switch|case|for|while|try|catch|finally|import|package|static|final|void|int|long|short|byte|char|boolean|float|double)\b/,
    'number': NUMBER,
    'annotation': /@\w+/,
    'punctuation': /[{}[\];(),.:]/
  });

  /* C / C++ / C# / Objective-C (simple) */
  extendLanguage('c', {
    'comment': /\/\/.*|\/\*[\s\S]*?\*\//,
    'string': STRING,
    'keyword': /\b(?:int|char|float|double|void|if|else|for|while|return|struct|typedef|sizeof|static|const|volatile|enum|switch|case|break|continue|goto)\b/,
    'number': NUMBER,
    'preprocessor': /#\s*[A-Za-z_]\w*/,
    'punctuation': /[{}[\];(),.:*]/
  });
  extendLanguage('cpp', Prism.languages.c);
  extendLanguage('csharp', Prism.languages.c);
  extendLanguage('objectivec', Prism.languages.c);

  /* Go */
  extendLanguage('go', {
    'comment': /\/\/.*|\/\*[\s\S]*?\*\//,
    'string': STRING,
    'keyword': /\b(?:package|import|func|var|const|type|struct|interface|return|if|else|for|range|select|go|defer)\b/,
    'number': NUMBER,
    'operator': /[-+*/%=<>!|&^]=?|[:.]/,
    'punctuation': /[{}[\];(),.:]/
  });

  /* Rust */
  extendLanguage('rust', {
    'comment': /\/\/.*|\/\*[\s\S]*?\*\//,
    'string': STRING,
    'keyword': /\b(?:fn|let|mut|pub|impl|trait|struct|enum|match|if|else|loop|for|while|use|mod|crate|super|Self|as|const|static)\b/,
    'number': NUMBER,
    'attribute': /#\[[^\]]+\]/,
    'punctuation': /[{}[\];(),.:]/
  });

  /* SQL */
  extendLanguage('sql', {
    'comment': /--.*|\/\*[\s\S]*?\*\//,
    'string': /'[^']*'/,
    'keyword': /\b(?:select|insert|update|delete|from|where|join|left|right|inner|outer|on|group|by|order|limit|offset|into|values|create|table|alter|drop)\b/i,
    'number': NUMBER,
    'operator': /[-+*/<>=]/,
    'punctuation': /[(),.;]/
  });

  /* JSON */
  extendLanguage('json', {
    'property': /"(?:\\.|[^\\"\r\n])*"(?=\s*:)/,
    'string': /"(?:\\.|[^\\"\r\n])*"(?!\s*:)/,
    'number': NUMBER,
    'punctuation': /[{}[\],:]/
  });

  /* Bash / Shell */
  extendLanguage('bash', {
    'comment': /#.*/,
    'string': /"(?:\\.|[^"\\\r\n])*"|'[^']*'/,
    'keyword': /\b(?:if|then|else|fi|for|in|do|done|case|esac|while|until|function)\b/,
    'variable': /\$[\w#?@!*-]+/,
    'number': NUMBER,
    'operator': /&&?|\|\|?|[<>]=?|=[=~]?/
  });
  extendLanguage('shell', Prism.languages.bash);
  extendLanguage('sh', Prism.languages.bash);

  /* Markdown (basic) */
  extendLanguage('markdown', {
    'heading': /^#{1,6} .+/m,
    'code': /```[\s\S]*?```/,
    'bold': /\*\*[\s\S]+?\*\*/,
    'italic': /\*(?:[^*]|\*(?!\*))+\*/
  });

  /* Ruby */
  extendLanguage('ruby', {
    'comment': /#.*|=begin[\s\S]*?=end/,
    'string': STRING,
    'keyword': /\b(?:def|class|module|if|else|elsif|end|do|while|until|for|break|next|return|yield|super|include|extend|attr_accessor)\b/,
    'symbol': /:\w+/,
    'number': NUMBER
  });

  /* PHP */
  extendLanguage('php', {
    'comment': /\/\/.*|\/\*[\s\S]*?\*\/|#.*/,
    'string': STRING,
    'keyword': /\b(?:echo|print|function|class|public|private|protected|if|else|foreach|for|while|return|namespace|use|new)\b/,
    'variable': /\$[A-Za-z_]\w*/,
    'number': NUMBER
  });

  /* Java-like languages cover many others (Kotlin, Scala) */
  extendLanguage('kotlin', Prism.languages.java);
  extendLanguage('scala', Prism.languages.java);

  /* SQL-like, config files */
  extendLanguage('yaml', {
    'comment': /#.*/,
    'key': /^[\w-]+(?=:)/m,
    'string': /"(?:\\.|[^"\\\r\n])*"|'[^']*'/,
    'number': NUMBER,
    'punctuation': /[:{}\[\],-]/
  });
  extendLanguage('ini', {
    'comment': /;.*/,
    'section': /^\[.+?\]/m,
    'key': /[^=]+(?==)/,
    'value': /=.*/
  });

  /* Dockerfile */
  extendLanguage('docker', {
    'comment': /#.*/,
    'keyword': /^\s*(?:FROM|RUN|CMD|LABEL|EXPOSE|ENV|ADD|COPY|ENTRYPOINT|VOLUME|USER|WORKDIR|ARG|ONBUILD|HEALTHCHECK)\b/m,
    'string': /"(?:\\.|[^"\\\r\n])*"|'[^']*'/
  });

  /* R, MATLAB, Julia (simple) */
  extendLanguage('r', {
    'comment': /#.*/,
    'string': STRING,
    'keyword': /\b(?:if|else|for|while|function|repeat|in|next|break|return)\b/,
    'number': NUMBER
  });
  extendLanguage('matlab', Prism.languages.r);
  extendLanguage('julia', Prism.languages.r);

  /* Other small languages */
  extendLanguage('perl', {
    'comment': /#.*/,
    'string': STRING,
    'variable': /\$[\w]+/,
    'keyword': /\b(?:my|sub|use|package|if|else|foreach|while|return)\b/
  });
  extendLanguage('lua', {
    'comment': /--.*/,
    'string': STRING,
    'keyword': /\b(?:function|end|local|if|then|else|elseif|for|in|do|while|repeat|until|break|return)\b/,
    'number': NUMBER
  });
  extendLanguage('powershell', {
    'comment': /#.*/,
    'string': STRING,
    'cmd': /\b(?:Get-|Set-|New-|Remove-)[A-Za-z]+\b/,
    'variable': /\$[A-Za-z_]\w*/
  });

  /* GraphQL (basic) */
  extendLanguage('graphql', {
    'comment': /#.*/,
    'string': STRING,
    'keyword': /\b(?:query|mutation|subscription|type|schema|extend|implements|interface|union|enum|input|scalar)\b/,
    'punctuation': /[!():=@{}[\],]/
  });

  /* Makefile */
  extendLanguage('makefile', {
    'comment': /#.*/,
    'keyword': /^[\w-]+:(?=\s)/m,
    'variable': /\$\([^)]+\)|\$\w+/,
    'punctuation': /[:]/,
  });

  /* Plain text fallback */
  extendLanguage('text', {});

  /* Auto-highlight on DOMContentLoaded */
  if (typeof document !== 'undefined') {
    document.addEventListener('DOMContentLoaded', function(){
      Prism.highlightAll();
    });
    // Provide a manual global
    global.Prism = Prism;
  } else {
    global.Prism = Prism;
  }

})(typeof window !== 'undefined' ? window : this);
